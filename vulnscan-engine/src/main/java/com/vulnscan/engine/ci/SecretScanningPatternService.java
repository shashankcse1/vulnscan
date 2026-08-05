package com.vulnscan.engine.ci;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.PushProtectionPolicyEntity;
import com.vulnscan.core.entity.SecretScanningPatternEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.PushProtectionPolicyRepository;
import com.vulnscan.core.repository.SecretScanningPatternRepository;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Wave 82 — GHAS custom patterns + push-protection policy catalog lite.
 * Never stores secret plaintext from evaluate matches — redacted cues only.
 */
@Service
public class SecretScanningPatternService {

    private static final Set<String> SCOPES = Set.of("ORG", "REPO", "APPLICATION");
    private static final Set<String> MODES = Set.of("BLOCK", "WARN");
    private final SecretScanningPatternRepository patternRepository;
    private final PushProtectionPolicyRepository policyRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();

    public SecretScanningPatternService(SecretScanningPatternRepository patternRepository,
                                        PushProtectionPolicyRepository policyRepository,
                                        ApplicationRepository applicationRepository,
                                        AuditService auditService) {
        this.patternRepository = patternRepository;
        this.policyRepository = policyRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPatterns(UUID tenantId, String q, Boolean enabled, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SecretScanningPatternEntity e : patternsFor(tenantId)) {
            if (enabled != null && e.isEnabled() != enabled) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getSecretType()) + " "
                        + nullToEmpty(e.getOwnerOrg())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(patternView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "GHAS custom patterns catalog (Wave 82)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> patternsSummary(UUID tenantId) {
        List<SecretScanningPatternEntity> rows = patternsFor(tenantId);
        int enabled = 0;
        int push = 0;
        int bound = 0;
        for (SecretScanningPatternEntity e : rows) {
            if (e.isEnabled()) enabled++;
            if (e.isPushProtectionEnabled()) push++;
            if (e.getApplicationId() != null || (e.getOwnerRepo() != null && !e.getOwnerRepo().isBlank())) {
                bound++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("patterns", rows.size());
        out.put("enabled", enabled);
        out.put("pushProtectionEnabled", push);
        out.put("bound", bound);
        out.put("policies", policyRepository.count());
        out.put("policiesEnabled", policyRepository.countByEnabledTrue());
        out.put("seedSource", patternRepository.countBySource("SEED"));
        out.put("liveSource", patternRepository.countBySource("LIVE"));
        out.put("cue", "GHAS custom patterns + push-protection summary (Wave 82)");
        return out;
    }

    @Transactional
    public Map<String, Object> syncPatterns(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 100));
        }
        String org = body != null && body.get("org") != null
                ? String.valueOf(body.get("org")).trim() : env("GITHUB_ORG");
        if (org == null || org.isBlank()) org = "acme";

        String token = env("GITHUB_TOKEN");
        List<Map<String, Object>> candidates = new ArrayList<>();
        String mode;
        if (!forceSeed && token != null) {
            mode = "patterns-live";
            try {
                candidates.addAll(fetchGithubPatterns(org, token, limit));
            } catch (Exception ex) {
                mode = "patterns-seed(live-failed)";
                candidates.addAll(seedPatterns(org, limit));
            }
        } else {
            mode = forceSeed ? "patterns-forceSeed" : "patterns-seed(no-token)";
            candidates.addAll(seedPatterns(org, limit));
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.contains("live") && !mode.contains("failed") ? "LIVE" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(patternView(upsertPattern(tenantId, c, source)));
            }
            // seed a default org push-protection policy if none
            ensureDefaultPolicy(tenantId, org, upserted);
        }

        auditService.record("SS_PATTERNS_SYNC", actor, "SecretScanningPattern", null,
                "upserted=" + (dryRun ? 0 : upserted.size()) + " mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("org", org);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "Custom patterns sync dry-run — set dryRun:false; forceSeed for lab"
                : "GHAS custom patterns synced");
        return out;
    }

    @Transactional
    public Map<String, Object> createPattern(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("name") == null || String.valueOf(body.get("name")).isBlank()) {
            throw new IllegalArgumentException("name required");
        }
        if (body.get("regex") == null || String.valueOf(body.get("regex")).isBlank()) {
            throw new IllegalArgumentException("regex required");
        }
        String regex = String.valueOf(body.get("regex"));
        try {
            Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("invalid regex: " + e.getDescription());
        }
        Map<String, Object> c = new LinkedHashMap<>(body);
        if (c.get("githubPatternId") == null) {
            c.put("githubPatternId", "local-" + UUID.randomUUID());
        }
        SecretScanningPatternEntity e = upsertPattern(tenantId, c, "MANUAL");
        auditService.record("SS_PATTERN_CREATED", actor, "SecretScanningPattern",
                e.getId().toString(), e.getName(), tenantId);
        Map<String, Object> out = patternView(e);
        out.put("cue", "Custom pattern created");
        return out;
    }

    @Transactional
    public Map<String, Object> bindPattern(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        SecretScanningPatternEntity e = patternRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Pattern not found"));
        if (body != null && body.get("applicationId") != null
                && !String.valueOf(body.get("applicationId")).isBlank()) {
            UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(appId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
            e.setApplicationId(appId);
        }
        if (body != null && body.get("ownerRepo") != null) {
            String repo = String.valueOf(body.get("ownerRepo")).trim();
            e.setOwnerRepo(repo.isBlank() ? null : repo);
        }
        if (body != null && body.get("ownerOrg") != null) {
            String org = String.valueOf(body.get("ownerOrg")).trim();
            e.setOwnerOrg(org.isBlank() ? null : org);
        }
        e.setUpdatedAt(Instant.now());
        patternRepository.save(e);
        auditService.record("SS_PATTERN_BOUND", actor, "SecretScanningPattern",
                e.getId().toString(), nullToEmpty(e.getOwnerRepo()), tenantId);
        Map<String, Object> out = patternView(e);
        out.put("cue", "Pattern bound to app/repo scope");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPolicies(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (PushProtectionPolicyEntity e : policiesFor(tenantId)) {
            items.add(policyView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("modes", MODES);
        out.put("scopes", SCOPES);
        out.put("cue", "Push-protection policies (Wave 82)");
        return out;
    }

    @Transactional
    public Map<String, Object> upsertPolicy(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String scope = String.valueOf(body.getOrDefault("scope", "ORG")).trim().toUpperCase(Locale.ROOT);
        if (!SCOPES.contains(scope)) throw new IllegalArgumentException("scope must be ORG|REPO|APPLICATION");
        String mode = String.valueOf(body.getOrDefault("mode", "BLOCK")).trim().toUpperCase(Locale.ROOT);
        if (!MODES.contains(mode)) throw new IllegalArgumentException("mode must be BLOCK|WARN");

        String ownerOrg = body.get("ownerOrg") == null ? null : String.valueOf(body.get("ownerOrg")).trim();
        String ownerRepo = body.get("ownerRepo") == null ? null : String.valueOf(body.get("ownerRepo")).trim();
        UUID applicationId = null;
        if (body.get("applicationId") != null && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
            if (applicationRepository.findById(applicationId).isEmpty()) {
                throw new IllegalArgumentException("Application not found");
            }
        }
        if ("ORG".equals(scope) && (ownerOrg == null || ownerOrg.isBlank())) {
            throw new IllegalArgumentException("ownerOrg required for ORG scope");
        }
        if ("REPO".equals(scope) && (ownerRepo == null || ownerRepo.isBlank())) {
            throw new IllegalArgumentException("ownerRepo required for REPO scope");
        }
        if ("APPLICATION".equals(scope) && applicationId == null) {
            throw new IllegalArgumentException("applicationId required for APPLICATION scope");
        }

        PushProtectionPolicyEntity e = findPolicy(tenantId, scope, ownerOrg, ownerRepo, applicationId)
                .orElseGet(PushProtectionPolicyEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setScope(scope);
        e.setOwnerOrg(ownerOrg);
        e.setOwnerRepo(ownerRepo);
        e.setApplicationId(applicationId);
        e.setMode(mode);
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setSource(body.get("source") == null ? "MANUAL" : String.valueOf(body.get("source")));
        if (body.get("patternIds") instanceof List<?> list) {
            try {
                e.setPatternIdsJson(mapper.writeValueAsString(list));
            } catch (Exception ignored) {
                e.setPatternIdsJson("[]");
            }
        } else if (body.get("patternIdsJson") != null) {
            e.setPatternIdsJson(String.valueOf(body.get("patternIdsJson")));
        }
        e.setUpdatedAt(Instant.now());
        policyRepository.save(e);
        auditService.record("PUSH_PROTECTION_UPSERT", actor, "PushProtectionPolicy",
                e.getId().toString(), scope + ":" + mode, tenantId);
        Map<String, Object> out = policyView(e);
        out.put("cue", "Push-protection policy upserted");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId) {
        Map<String, Object> eval = evaluate(body == null ? Map.of() : body, tenantId, true);
        eval.put("cue", "Push-protection preview — redacted matches only; dry-run evaluate");
        return eval;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId) {
        return evaluate(body == null ? Map.of() : body, tenantId, false);
    }

    private Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, boolean preview) {
        String content = body.get("content") == null ? "" : String.valueOf(body.get("content"));
        if (content.isBlank() && body.get("samples") instanceof List<?> samples) {
            StringBuilder sb = new StringBuilder();
            for (Object s : samples) sb.append(s).append('\n');
            content = sb.toString();
        }
        if (content.isBlank()) {
            content = "demo ACME_INTERNALTOKENVALUE12345 and staging_pwd_abcdefghijklmnop";
        }

        String ownerOrg = body.get("ownerOrg") == null ? null : String.valueOf(body.get("ownerOrg"));
        String ownerRepo = body.get("ownerRepo") == null ? null : String.valueOf(body.get("ownerRepo"));
        UUID applicationId = null;
        if (body.get("applicationId") != null && !String.valueOf(body.get("applicationId")).isBlank()) {
            applicationId = UUID.fromString(String.valueOf(body.get("applicationId")));
        }

        PushProtectionPolicyEntity policy = resolvePolicy(tenantId, ownerOrg, ownerRepo, applicationId);
        List<SecretScanningPatternEntity> patterns = resolvePatterns(tenantId, policy, ownerOrg, ownerRepo, applicationId);

        List<Map<String, Object>> matches = new ArrayList<>();
        for (SecretScanningPatternEntity p : patterns) {
            if (!p.isEnabled() || !p.isPushProtectionEnabled()) continue;
            try {
                Pattern rx = Pattern.compile(p.getRegex());
                Matcher m = rx.matcher(content);
                int count = 0;
                while (m.find() && count < 5) {
                    Map<String, Object> hit = new LinkedHashMap<>();
                    hit.put("patternId", p.getId().toString());
                    hit.put("patternName", p.getName());
                    hit.put("secretType", p.getSecretType());
                    hit.put("start", m.start());
                    hit.put("end", m.end());
                    hit.put("redacted", redact(m.group()));
                    matches.add(hit);
                    count++;
                }
            } catch (PatternSyntaxException ignored) {
            }
        }

        String mode = policy == null ? "BLOCK" : policy.getMode();
        boolean enabled = policy == null || policy.isEnabled();
        boolean blocked = enabled && !matches.isEmpty() && "BLOCK".equalsIgnoreCase(mode);
        boolean warned = enabled && !matches.isEmpty() && "WARN".equalsIgnoreCase(mode);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("preview", preview);
        out.put("passed", !blocked);
        out.put("blocked", blocked);
        out.put("warned", warned);
        out.put("mode", mode);
        out.put("policyId", policy == null ? null : policy.getId().toString());
        out.put("patternsEvaluated", patterns.size());
        out.put("matchCount", matches.size());
        out.put("matches", matches);
        out.put("cue", blocked
                ? "Push protection BLOCK — custom pattern matched (Wave 82)"
                : (warned ? "Push protection WARN — custom pattern matched"
                : "Push protection clear — no custom pattern matches"));
        return out;
    }

    private PushProtectionPolicyEntity resolvePolicy(UUID tenantId, String ownerOrg,
                                                     String ownerRepo, UUID applicationId) {
        if (applicationId != null) {
            Optional<PushProtectionPolicyEntity> app = tenantId == null
                    ? policyRepository.findByScopeAndApplicationId("APPLICATION", applicationId)
                    : policyRepository.findByTenantIdAndScopeAndApplicationId(tenantId, "APPLICATION", applicationId);
            if (app.isPresent()) return app.get();
        }
        if (ownerRepo != null && !ownerRepo.isBlank()) {
            Optional<PushProtectionPolicyEntity> repo = tenantId == null
                    ? policyRepository.findByScopeAndOwnerRepo("REPO", ownerRepo)
                    : policyRepository.findByTenantIdAndScopeAndOwnerRepo(tenantId, "REPO", ownerRepo);
            if (repo.isPresent()) return repo.get();
            String org = ownerRepo.contains("/") ? ownerRepo.substring(0, ownerRepo.indexOf('/')) : ownerOrg;
            if (org != null && !org.isBlank()) {
                Optional<PushProtectionPolicyEntity> o = tenantId == null
                        ? policyRepository.findByScopeAndOwnerOrg("ORG", org)
                        : policyRepository.findByTenantIdAndScopeAndOwnerOrg(tenantId, "ORG", org);
                if (o.isPresent()) return o.get();
            }
        }
        if (ownerOrg != null && !ownerOrg.isBlank()) {
            Optional<PushProtectionPolicyEntity> o = tenantId == null
                    ? policyRepository.findByScopeAndOwnerOrg("ORG", ownerOrg)
                    : policyRepository.findByTenantIdAndScopeAndOwnerOrg(tenantId, "ORG", ownerOrg);
            if (o.isPresent()) return o.get();
        }
        for (PushProtectionPolicyEntity e : policiesFor(tenantId)) {
            if (e.isEnabled()) return e;
        }
        return null;
    }

    private List<SecretScanningPatternEntity> resolvePatterns(UUID tenantId,
                                                              PushProtectionPolicyEntity policy,
                                                              String ownerOrg, String ownerRepo,
                                                              UUID applicationId) {
        Set<UUID> filter = new LinkedHashSet<>();
        if (policy != null && policy.getPatternIdsJson() != null && !policy.getPatternIdsJson().isBlank()) {
            try {
                List<String> ids = mapper.readValue(policy.getPatternIdsJson(), new TypeReference<>() {});
                for (String id : ids) {
                    try { filter.add(UUID.fromString(id)); } catch (Exception ignored) {}
                }
            } catch (Exception ignored) {
            }
        }
        List<SecretScanningPatternEntity> out = new ArrayList<>();
        for (SecretScanningPatternEntity p : patternsFor(tenantId)) {
            if (!p.isEnabled()) continue;
            if (!filter.isEmpty() && !filter.contains(p.getId())) continue;
            if (applicationId != null && p.getApplicationId() != null
                    && !applicationId.equals(p.getApplicationId())) continue;
            if (ownerRepo != null && p.getOwnerRepo() != null && !p.getOwnerRepo().isBlank()
                    && !ownerRepo.equalsIgnoreCase(p.getOwnerRepo())) continue;
            if (ownerOrg != null && p.getOwnerOrg() != null && !p.getOwnerOrg().isBlank()
                    && !ownerOrg.equalsIgnoreCase(p.getOwnerOrg())
                    && (ownerRepo == null || !ownerRepo.toLowerCase(Locale.ROOT)
                    .startsWith(p.getOwnerOrg().toLowerCase(Locale.ROOT) + "/"))) continue;
            out.add(p);
        }
        return out;
    }

    private void ensureDefaultPolicy(UUID tenantId, String org, List<Map<String, Object>> patterns) {
        Optional<PushProtectionPolicyEntity> existing = tenantId == null
                ? policyRepository.findByScopeAndOwnerOrg("ORG", org)
                : policyRepository.findByTenantIdAndScopeAndOwnerOrg(tenantId, "ORG", org);
        if (existing.isPresent()) return;
        List<String> ids = new ArrayList<>();
        for (Map<String, Object> p : patterns) {
            if (p.get("id") != null) ids.add(String.valueOf(p.get("id")));
        }
        PushProtectionPolicyEntity e = new PushProtectionPolicyEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setScope("ORG");
        e.setOwnerOrg(org);
        e.setEnabled(true);
        e.setMode("BLOCK");
        e.setSource("SEED");
        try {
            e.setPatternIdsJson(mapper.writeValueAsString(ids));
        } catch (Exception ignored) {
            e.setPatternIdsJson("[]");
        }
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        policyRepository.save(e);
    }

    private SecretScanningPatternEntity upsertPattern(UUID tenantId, Map<String, Object> c, String source) {
        String githubId = c.get("githubPatternId") == null ? null : String.valueOf(c.get("githubPatternId"));
        String name = String.valueOf(c.getOrDefault("name", "pattern"));
        Optional<SecretScanningPatternEntity> found = Optional.empty();
        if (githubId != null && !githubId.isBlank()) {
            found = tenantId == null
                    ? patternRepository.findByGithubPatternId(githubId)
                    : patternRepository.findByTenantIdAndGithubPatternId(tenantId, githubId);
        }
        if (found.isEmpty()) {
            found = tenantId == null
                    ? patternRepository.findByName(name)
                    : patternRepository.findByTenantIdAndName(tenantId, name);
        }
        SecretScanningPatternEntity e = found.orElseGet(SecretScanningPatternEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
        }
        e.setTenantId(tenantId);
        e.setGithubPatternId(githubId);
        e.setName(name);
        e.setSecretType(c.get("secretType") == null ? name : String.valueOf(c.get("secretType")));
        e.setRegex(String.valueOf(c.getOrDefault("regex", ".+")));
        e.setDescription(c.get("description") == null ? null : String.valueOf(c.get("description")));
        e.setEnabled(c.get("enabled") == null || Boolean.parseBoolean(String.valueOf(c.get("enabled"))));
        e.setPushProtectionEnabled(c.get("pushProtectionEnabled") == null
                || Boolean.parseBoolean(String.valueOf(c.get("pushProtectionEnabled"))));
        if (c.get("ownerOrg") != null) e.setOwnerOrg(String.valueOf(c.get("ownerOrg")));
        e.setSource(source);
        try {
            e.setRawJson(mapper.writeValueAsString(c));
        } catch (Exception ignored) {
        }
        e.setSyncedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        return patternRepository.save(e);
    }

    private List<Map<String, Object>> seedPatterns(String org, int limit) {
        Object[][] rows = {
                {"seed-acme-token", "acme_internal_token", "acme_internal_token",
                        "ACME_[A-Za-z0-9]{20,40}", "Acme internal API tokens"},
                {"seed-staging-pwd", "staging_db_password", "staging_db_password",
                        "staging_pwd_[a-z0-9]{16}", "Staging DB password cue"},
                {"seed-slack-hook", "custom_slack_webhook", "slack_webhook",
                        "hooks\\.slack\\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
                        "Custom Slack incoming webhook"},
                {"seed-private-key-marker", "acme_private_key_marker", "private_key",
                        "-----BEGIN ACME PRIVATE KEY-----", "Acme-marked private key block"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object[] r : rows) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("githubPatternId", r[0]);
            m.put("name", r[1]);
            m.put("secretType", r[2]);
            m.put("regex", r[3]);
            m.put("description", r[4]);
            m.put("ownerOrg", org);
            m.put("enabled", true);
            m.put("pushProtectionEnabled", true);
            out.add(m);
        }
        return out;
    }

    private List<Map<String, Object>> fetchGithubPatterns(String org, String token, int limit) throws Exception {
        String url = "https://api.github.com/orgs/" + org + "/secret-scanning/custom-patterns";
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException("GitHub custom-patterns " + resp.statusCode());
        }
        JsonNode arr = mapper.readTree(resp.body());
        List<Map<String, Object>> out = new ArrayList<>();
        if (!arr.isArray()) return out;
        for (JsonNode n : arr) {
            if (out.size() >= limit) break;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("githubPatternId", n.path("id").asText(n.path("name").asText()));
            m.put("name", n.path("name").asText("pattern"));
            m.put("secretType", n.path("name").asText("custom"));
            m.put("regex", n.path("regex").asText(n.path("pattern").asText(".+")));
            m.put("description", n.path("description").asText(""));
            m.put("ownerOrg", org);
            m.put("enabled", n.path("state").asText("published").equalsIgnoreCase("published")
                    || n.path("enabled").asBoolean(true));
            m.put("pushProtectionEnabled", n.path("push_protection_enabled").asBoolean(true));
            out.add(m);
        }
        return out;
    }

    private Optional<PushProtectionPolicyEntity> findPolicy(UUID tenantId, String scope,
                                                            String ownerOrg, String ownerRepo,
                                                            UUID applicationId) {
        return switch (scope) {
            case "ORG" -> tenantId == null
                    ? policyRepository.findByScopeAndOwnerOrg(scope, ownerOrg)
                    : policyRepository.findByTenantIdAndScopeAndOwnerOrg(tenantId, scope, ownerOrg);
            case "REPO" -> tenantId == null
                    ? policyRepository.findByScopeAndOwnerRepo(scope, ownerRepo)
                    : policyRepository.findByTenantIdAndScopeAndOwnerRepo(tenantId, scope, ownerRepo);
            case "APPLICATION" -> tenantId == null
                    ? policyRepository.findByScopeAndApplicationId(scope, applicationId)
                    : policyRepository.findByTenantIdAndScopeAndApplicationId(tenantId, scope, applicationId);
            default -> Optional.empty();
        };
    }

    private Map<String, Object> patternView(SecretScanningPatternEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("githubPatternId", e.getGithubPatternId());
        m.put("name", e.getName());
        m.put("secretType", e.getSecretType());
        m.put("regex", e.getRegex());
        m.put("description", e.getDescription());
        m.put("enabled", e.isEnabled());
        m.put("pushProtectionEnabled", e.isPushProtectionEnabled());
        m.put("ownerOrg", e.getOwnerOrg());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("bound", e.getApplicationId() != null
                || (e.getOwnerRepo() != null && !e.getOwnerRepo().isBlank()));
        m.put("source", e.getSource());
        m.put("syncedAt", e.getSyncedAt() == null ? null : e.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> policyView(PushProtectionPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("scope", e.getScope());
        m.put("ownerOrg", e.getOwnerOrg());
        m.put("ownerRepo", e.getOwnerRepo());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("enabled", e.isEnabled());
        m.put("mode", e.getMode());
        m.put("patternIdsJson", e.getPatternIdsJson());
        m.put("source", e.getSource());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private List<SecretScanningPatternEntity> patternsFor(UUID tenantId) {
        if (tenantId == null) return patternRepository.findAllByOrderByNameAsc();
        List<SecretScanningPatternEntity> t = patternRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return patternRepository.findAllByOrderByNameAsc();
    }

    private List<PushProtectionPolicyEntity> policiesFor(UUID tenantId) {
        if (tenantId == null) return policyRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
        List<PushProtectionPolicyEntity> t = policyRepository.findByTenantIdOrderByUpdatedAtDesc(tenantId);
        if (!t.isEmpty()) return t;
        return policyRepository.findAllByOrderByUpdatedAtDescCreatedAtDesc();
    }

    private static String redact(String s) {
        if (s == null || s.isEmpty()) return "";
        if (s.length() <= 6) return "***";
        return s.substring(0, 3) + "***" + s.substring(s.length() - 2);
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null || v.isBlank() ? null : v.trim();
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
