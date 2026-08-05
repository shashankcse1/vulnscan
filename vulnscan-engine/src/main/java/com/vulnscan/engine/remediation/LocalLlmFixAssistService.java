package com.vulnscan.engine.remediation;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.LlmAssistCacheEntity;
import com.vulnscan.core.entity.LlmAssistRunEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.LlmAssistCacheRepository;
import com.vulnscan.core.repository.LlmAssistRunRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import com.vulnscan.engine.fix.ManifestPatcher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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
import java.util.regex.Pattern;

/**
 * Wave 129 — Local-LLM fix assist (Ollama) lite.
 * AI remediation that never leaves the VPC — not Copilot Autofix SaaS / not Snyk DeepCode AI cloud.
 */
@Service
public class LocalLlmFixAssistService {

    private static final Logger log = LoggerFactory.getLogger(LocalLlmFixAssistService.class);
    private static final String CUE =
            "Local Ollama fix assist — not Copilot Autofix SaaS / not Snyk DeepCode AI cloud";
    private static final int MAX_SNIPPET = 2000;
    private static final int BATCH_LIMIT = 5;
    private static final Duration CACHE_TTL = Duration.ofDays(7);
    private static final Pattern SECRET = Pattern.compile(
            "(?i)(password|secret|api[_-]?key|token|authorization|bearer)\\s*[=:]\\s*['\"]?[^\\s'\"]{4,}['\"]?");

    private final LlmAssistRunRepository runRepository;
    private final LlmAssistCacheRepository cacheRepository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ManifestPatcher manifestPatcher;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper;
    private final HttpClient http;

    public LocalLlmFixAssistService(LlmAssistRunRepository runRepository,
                                    LlmAssistCacheRepository cacheRepository,
                                    FindingRepository findingRepository,
                                    AuditService auditService,
                                    ManifestPatcher manifestPatcher,
                                    VulnScanProperties properties,
                                    ObjectMapper mapper) {
        this.runRepository = runRepository;
        this.cacheRepository = cacheRepository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.manifestPatcher = manifestPatcher;
        this.properties = properties;
        this.mapper = mapper;
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    }

    @Transactional(readOnly = true)
    public Map<String, Object> status() {
        String ollamaUrl = ollamaBaseUrl();
        String model = ollamaModel();
        boolean reachable = probeOllama(ollamaUrl);
        boolean airGap = properties.isAirGap();
        String provider = airGap ? "HEURISTIC" : (reachable ? "OLLAMA" : "HEURISTIC");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("ollamaReachable", reachable);
        out.put("ollamaUrl", ollamaUrl);
        out.put("model", model);
        out.put("airGap", airGap);
        out.put("provider", provider);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        long runs = tenantId == null
                ? runRepository.count()
                : runRepository.findByTenantIdOrderByCreatedAtDesc(tenantId).size();
        long cache = tenantId == null ? cacheRepository.count() : cacheRepository.countByTenantId(tenantId);
        long accepted = tenantId == null
                ? runRepository.countByAcceptedTrue()
                : runRepository.countByTenantIdAndAcceptedTrue(tenantId);
        Map<String, Long> byProvider = new LinkedHashMap<>();
        for (String p : List.of("OLLAMA", "HEURISTIC", "SEED")) {
            long c = tenantId == null
                    ? runRepository.countByProvider(p)
                    : runRepository.countByTenantIdAndProvider(tenantId, p);
            if (c > 0) byProvider.put(p, c);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("runs", runs);
        out.put("cacheEntries", cache);
        out.put("accepted", accepted);
        out.put("byProvider", byProvider);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> suggest(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> req = body == null ? Map.of() : body;
        boolean dryRun = flag(req, "dryRun", true);
        boolean forceSeed = flag(req, "forceSeed", false);
        UUID findingId = parseUuid(req.get("findingId"));
        FindingEntity finding = findingId == null ? null : findingRepository.findById(findingId).orElse(null);

        String title = str(req, "title", finding == null ? null : finding.getTitle());
        String pkg = str(req, "package", finding == null ? null : finding.getPackageName());
        String cve = str(req, "cve", finding == null ? null : finding.getCveId());
        String remediation = str(req, "remediation", finding == null ? null : finding.getRemediation());
        String codeSnippet = str(req, "codeSnippet", null);

        String fingerprint = buildFingerprint(cve, pkg, title);
        if (!forceSeed && !flag(req, "skipCache", false)) {
            Optional<LlmAssistCacheEntity> cached = lookupCache(tenantId, fingerprint);
            if (cached.isPresent()) {
                return buildSuggestResponse(cached.get(), findingId, dryRun, true, fingerprint);
            }
        }

        String redactedSnippet = redactAndTruncate(codeSnippet);
        String prompt = buildPrompt(title, pkg, cve, remediation, redactedSnippet);
        int promptChars = prompt.length();

        String provider;
        String model = null;
        String suggestion;

        if (forceSeed) {
            provider = "SEED";
            suggestion = seedSuggestion(title, pkg, cve, remediation);
        } else if (properties.isAirGap() || !probeOllama(ollamaBaseUrl())) {
            provider = "HEURISTIC";
            suggestion = heuristicSuggestion(title, pkg, cve, remediation, redactedSnippet);
        } else {
            provider = "OLLAMA";
            model = ollamaModel();
            suggestion = ollamaSuggest(prompt, model);
            if (suggestion == null || suggestion.isBlank()) {
                provider = "HEURISTIC";
                suggestion = heuristicSuggestion(title, pkg, cve, remediation, redactedSnippet);
            }
        }

        int responseChars = suggestion == null ? 0 : suggestion.length();
        UUID runId = persistRun(tenantId, "suggest", dryRun, provider, model, findingId,
                promptChars, responseChars, false, truncateDetail(suggestion), actor);

        if (!dryRun && suggestion != null && !suggestion.isBlank()) {
            cacheSuggestion(tenantId, fingerprint, suggestion, provider, model);
        }

        auditService.record("llm-assist.suggest", actor, "llm_assist_run", runId.toString(),
                provider + " chars=" + responseChars, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("runId", runId);
        out.put("provider", provider);
        out.put("model", model);
        out.put("suggestion", suggestion);
        out.put("dryRun", dryRun);
        out.put("cached", false);
        out.put("fingerprint", fingerprint);
        out.put("promptChars", promptChars);
        out.put("responseChars", responseChars);
        out.put("findingId", findingId);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> suggestBatch(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> req = body == null ? Map.of() : body;
        boolean dryRun = flag(req, "dryRun", true);
        boolean forceSeed = flag(req, "forceSeed", false);
        List<UUID> findingIds = parseUuidList(req.get("findingIds"));

        if (findingIds.isEmpty()) {
            findingIds = selectHighFindings(tenantId);
        }

        List<Map<String, Object>> items = new ArrayList<>();
        for (UUID fid : findingIds.stream().limit(BATCH_LIMIT).toList()) {
            FindingEntity f = findingRepository.findById(fid).orElse(null);
            if (f == null) continue;
            Map<String, Object> one = new LinkedHashMap<>();
            one.put("findingId", fid);
            one.put("title", f.getTitle());
            one.put("severity", f.getSeverity() == null ? null : f.getSeverity().name());
            Map<String, Object> subBody = new LinkedHashMap<>();
            subBody.put("findingId", fid.toString());
            subBody.put("dryRun", dryRun);
            subBody.put("forceSeed", forceSeed);
            Map<String, Object> result = suggest(subBody, tenantId, actor);
            one.put("provider", result.get("provider"));
            one.put("suggestion", result.get("suggestion"));
            one.put("runId", result.get("runId"));
            items.add(one);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("count", items.size());
        out.put("limit", BATCH_LIMIT);
        out.put("items", items);
        out.put("dryRun", dryRun);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> apply(Map<String, Object> body, UUID tenantId, String actor) {
        Map<String, Object> req = body == null ? Map.of() : body;
        boolean dryRun = flag(req, "dryRun", true);
        boolean confirmAction = flag(req, "confirmAction", false);
        UUID runId = parseUuid(req.get("runId"));
        UUID findingId = parseUuid(req.get("findingId"));
        String suggestion = str(req, "suggestion", null);

        LlmAssistRunEntity run = runId == null ? null : runRepository.findById(runId).orElse(null);
        if (suggestion == null && run != null && run.getDetail() != null) {
            suggestion = run.getDetail();
        }
        if (findingId == null && run != null) {
            findingId = run.getFindingId();
        }

        FindingEntity finding = findingId == null ? null : findingRepository.findById(findingId).orElse(null);
        Map<String, Object> patchPlan = buildPatchPlan(finding, suggestion);

        boolean applied = false;
        String noteAppend = null;
        if (!dryRun && confirmAction && finding != null && suggestion != null && !suggestion.isBlank()) {
            noteAppend = "\n\n--- LLM assist (" + Instant.now() + ") ---\n" + suggestion;
            String existing = finding.getRemediation() == null ? "" : finding.getRemediation();
            finding.setRemediation(existing + noteAppend);
            findingRepository.save(finding);
            applied = true;
            if (run != null) {
                run.setAccepted(true);
                runRepository.save(run);
            }
            auditService.record("llm-assist.apply", actor, "finding", findingId.toString(),
                    "appended remediation note", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("dryRun", dryRun);
        out.put("confirmAction", confirmAction);
        out.put("applied", applied);
        out.put("findingId", findingId);
        out.put("runId", runId);
        out.put("patchPlan", patchPlan);
        out.put("fixPrHint", "POST /api/v1/scans/{scanId}/fix-pr with aiPatches=false for manifest bumps");
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> recentRuns(UUID tenantId, int limit) {
        List<LlmAssistRunEntity> rows = tenantId == null
                ? runRepository.findAllByOrderByCreatedAtDesc()
                : runRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (LlmAssistRunEntity r : rows.stream().limit(Math.max(1, Math.min(limit, 100))).toList()) {
            items.add(runRow(r));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("count", items.size());
        out.put("items", items);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> cacheLookup(UUID tenantId, String fingerprint, String cve, String pkg) {
        String fp = fingerprint;
        if (fp == null || fp.isBlank()) {
            fp = buildFingerprint(cve, pkg, null);
        }
        Optional<LlmAssistCacheEntity> hit = lookupCache(tenantId, fp);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("fingerprint", fp);
        out.put("hit", hit.isPresent());
        if (hit.isPresent()) {
            LlmAssistCacheEntity c = hit.get();
            out.put("provider", c.getProvider());
            out.put("model", c.getModel());
            out.put("fetchedAt", c.getFetchedAt());
            out.put("expiresAt", c.getExpiresAt());
            try {
                out.put("suggestion", mapper.readTree(c.getSuggestionJson()).path("text").asText(""));
            } catch (Exception e) {
                out.put("suggestion", c.getSuggestionJson());
            }
        }
        return out;
    }

    private Map<String, Object> buildSuggestResponse(LlmAssistCacheEntity cached, UUID findingId,
                                                     boolean dryRun, boolean fromCache, String fingerprint) {
        String suggestion;
        try {
            suggestion = mapper.readTree(cached.getSuggestionJson()).path("text").asText("");
        } catch (Exception e) {
            suggestion = cached.getSuggestionJson();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("feature", "local-llm-fix-assist");
        out.put("runId", null);
        out.put("provider", cached.getProvider());
        out.put("model", cached.getModel());
        out.put("suggestion", suggestion);
        out.put("dryRun", dryRun);
        out.put("cached", fromCache);
        out.put("fingerprint", fingerprint);
        out.put("promptChars", 0);
        out.put("responseChars", suggestion == null ? 0 : suggestion.length());
        out.put("findingId", findingId);
        out.put("cue", CUE);
        return out;
    }

    private Optional<LlmAssistCacheEntity> lookupCache(UUID tenantId, String fingerprint) {
        if (fingerprint == null || fingerprint.isBlank()) return Optional.empty();
        Optional<LlmAssistCacheEntity> hit = cacheRepository.findByTenantIdAndFingerprint(tenantId, fingerprint);
        if (hit.isEmpty()) return Optional.empty();
        LlmAssistCacheEntity c = hit.get();
        if (c.getExpiresAt() != null && c.getExpiresAt().isBefore(Instant.now())) {
            return Optional.empty();
        }
        return hit;
    }

    private void cacheSuggestion(UUID tenantId, String fingerprint, String suggestion,
                                 String provider, String model) {
        if (fingerprint == null || fingerprint.isBlank() || suggestion == null) return;
        try {
            LlmAssistCacheEntity c = cacheRepository.findByTenantIdAndFingerprint(tenantId, fingerprint)
                    .orElseGet(LlmAssistCacheEntity::new);
            if (c.getId() == null) c.setId(UUID.randomUUID());
            c.setTenantId(tenantId);
            c.setFingerprint(fingerprint);
            c.setSuggestionJson(mapper.writeValueAsString(Map.of("text", suggestion)));
            c.setProvider(provider);
            c.setModel(model);
            c.setFetchedAt(Instant.now());
            c.setExpiresAt(Instant.now().plus(CACHE_TTL));
            cacheRepository.save(c);
        } catch (Exception e) {
            log.debug("LLM assist cache write failed: {}", e.getMessage());
        }
    }

    private UUID persistRun(UUID tenantId, String mode, boolean dryRun, String provider, String model,
                            UUID findingId, int promptChars, int responseChars, boolean accepted,
                            String detail, String actor) {
        LlmAssistRunEntity r = new LlmAssistRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setProvider(provider);
        r.setModel(model);
        r.setFindingId(findingId);
        r.setPromptChars(promptChars);
        r.setResponseChars(responseChars);
        r.setAccepted(accepted);
        r.setDetail(detail);
        r.setActor(actor == null ? "system" : actor);
        r.setCreatedAt(Instant.now());
        runRepository.save(r);
        return r.getId();
    }

    private Map<String, Object> runRow(LlmAssistRunEntity r) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", r.getId());
        row.put("mode", r.getMode());
        row.put("dryRun", r.isDryRun());
        row.put("provider", r.getProvider());
        row.put("model", r.getModel());
        row.put("findingId", r.getFindingId());
        row.put("promptChars", r.getPromptChars());
        row.put("responseChars", r.getResponseChars());
        row.put("accepted", r.isAccepted());
        row.put("createdAt", r.getCreatedAt());
        return row;
    }

    private List<UUID> selectHighFindings(UUID tenantId) {
        List<FindingEntity> pool = tenantId == null
                ? findingRepository.findTop200ByOrderByRiskScoreDesc()
                : findingRepository.findTop200ByTenantIdOrderByRiskScoreDesc(tenantId);
        List<UUID> ids = new ArrayList<>();
        for (FindingEntity f : pool) {
            if (f.getStatus() != FindingStatus.OPEN) continue;
            if (f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH) continue;
            ids.add(f.getId());
            if (ids.size() >= BATCH_LIMIT) break;
        }
        return ids;
    }

    private Map<String, Object> buildPatchPlan(FindingEntity finding, String suggestion) {
        Map<String, Object> plan = new LinkedHashMap<>();
        if (finding == null) {
            plan.put("steps", List.of("No finding linked — review suggestion manually"));
            return plan;
        }
        List<String> steps = new ArrayList<>();
        String fixed = manifestPatcher.extractFixedVersion(finding.getRemediation());
        if (fixed != null && finding.getPackageName() != null) {
            steps.add("Bump " + finding.getPackageName() + " to " + fixed + " in manifest");
        }
        if (suggestion != null && !suggestion.isBlank()) {
            steps.add("Apply LLM suggestion (review before merge)");
        }
        steps.add("Run tests and re-scan");
        plan.put("package", finding.getPackageName());
        plan.put("cve", finding.getCveId());
        plan.put("fixedVersion", fixed);
        plan.put("steps", steps);
        return plan;
    }

    private String seedSuggestion(String title, String pkg, String cve, String remediation) {
        StringBuilder sb = new StringBuilder();
        sb.append("## Remediation plan (seed)\n\n");
        if (cve != null && !cve.isBlank()) sb.append("- Address ").append(cve).append("\n");
        if (pkg != null && !pkg.isBlank()) {
            String fixed = manifestPatcher.extractFixedVersion(remediation);
            if (fixed != null) {
                sb.append("- Upgrade `").append(pkg).append("` to `").append(fixed).append("`\n");
                sb.append("```diff\n- \"").append(pkg).append("\": \"*\"\n+ \"").append(pkg)
                        .append("\": \"").append(fixed).append("\"\n```\n");
            } else {
                sb.append("- Review and upgrade `").append(pkg).append("` to a patched release\n");
            }
        }
        if (title != null && !title.isBlank()) sb.append("- Fix: ").append(title).append("\n");
        if (remediation != null && !remediation.isBlank()) {
            sb.append("\n").append(remediation.trim()).append("\n");
        }
        sb.append("\n_Re-run scan after applying changes._");
        return sb.toString();
    }

    private String heuristicSuggestion(String title, String pkg, String cve, String remediation,
                                       String snippet) {
        String fixed = manifestPatcher.extractFixedVersion(remediation);
        StringBuilder sb = new StringBuilder();
        sb.append("## Heuristic fix steps\n\n");
        if (cve != null && !cve.isBlank()) sb.append("1. Remediate ").append(cve).append("\n");
        if (pkg != null && !pkg.isBlank() && fixed != null) {
            sb.append("2. Upgrade ").append(pkg).append(" to ").append(fixed).append("\n");
        } else if (pkg != null && !pkg.isBlank()) {
            sb.append("2. Upgrade ").append(pkg).append(" to latest patched version\n");
        }
        if (remediation != null && !remediation.isBlank()) {
            sb.append("3. ").append(remediation.trim()).append("\n");
        } else if (title != null) {
            sb.append("3. Address: ").append(title).append("\n");
        }
        if (snippet != null && !snippet.isBlank()) {
            sb.append("\n_Source context was redacted/truncated; apply changes manually._\n");
        }
        return sb.toString();
    }

    private String ollamaSuggest(String prompt, String model) {
        try {
            Map<String, Object> body = Map.of(
                    "model", model,
                    "prompt", prompt,
                    "stream", false,
                    "options", Map.of("temperature", 0.2)
            );
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(ollamaBaseUrl() + "/api/generate"))
                    .timeout(Duration.ofSeconds(60))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                log.debug("Ollama generate HTTP {}: {}", resp.statusCode(), resp.body());
                return null;
            }
            JsonNode root = mapper.readTree(resp.body());
            return root.path("response").asText(null);
        } catch (Exception e) {
            log.debug("Ollama suggest failed: {}", e.getMessage());
            return null;
        }
    }

    private String buildPrompt(String title, String pkg, String cve, String remediation, String snippet) {
        StringBuilder sb = new StringBuilder();
        sb.append("You are a security fix assistant. Return a unified diff or numbered remediation steps only. ")
                .append("Never include secrets, credentials, or invented CVEs.\n\n");
        if (title != null) sb.append("Finding: ").append(title).append("\n");
        if (cve != null) sb.append("CVE: ").append(cve).append("\n");
        if (pkg != null) sb.append("Package: ").append(pkg).append("\n");
        if (remediation != null) sb.append("Known remediation: ").append(remediation).append("\n");
        if (snippet != null && !snippet.isBlank()) {
            sb.append("\nRedacted code snippet:\n```\n").append(snippet).append("\n```\n");
        }
        return sb.toString();
    }

    private boolean probeOllama(String baseUrl) {
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(baseUrl + "/api/tags"))
                    .timeout(Duration.ofSeconds(3))
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            return resp.statusCode() >= 200 && resp.statusCode() < 300;
        } catch (Exception e) {
            return false;
        }
    }

    private String ollamaBaseUrl() {
        String url = System.getenv().getOrDefault("OLLAMA_URL", "http://127.0.0.1:11434");
        return url.replaceAll("/$", "");
    }

    private String ollamaModel() {
        String m = System.getenv("VULNSCAN_OLLAMA_MODEL");
        if (m == null || m.isBlank()) m = System.getenv("OLLAMA_MODEL");
        if (m == null || m.isBlank()) m = "llama3.2";
        return m;
    }

    static String buildFingerprint(String cve, String pkg, String title) {
        String c = cve == null ? "" : cve.trim().toUpperCase(Locale.ROOT);
        String p = pkg == null ? "" : pkg.trim().toLowerCase(Locale.ROOT);
        if (!c.isBlank() || !p.isBlank()) return c + "|" + p;
        return title == null ? "unknown" : title.trim().toLowerCase(Locale.ROOT);
    }

    static String redactAndTruncate(String snippet) {
        if (snippet == null || snippet.isBlank()) return "";
        String redacted = SECRET.matcher(snippet).replaceAll("$1=[REDACTED]");
        return redacted.length() <= MAX_SNIPPET ? redacted : redacted.substring(0, MAX_SNIPPET);
    }

    private static String truncateDetail(String s) {
        if (s == null) return null;
        return s.length() <= 4000 ? s : s.substring(0, 4000);
    }

    private static boolean flag(Map<String, Object> body, String key, boolean def) {
        Object v = body.get(key);
        if (v == null) return def;
        if (v instanceof Boolean b) return b;
        return Boolean.parseBoolean(String.valueOf(v));
    }

    private static String str(Map<String, Object> body, String key, String def) {
        Object v = body.get(key);
        if (v == null) return def;
        String s = String.valueOf(v);
        return s.isBlank() ? def : s;
    }

    private static UUID parseUuid(Object raw) {
        if (raw == null) return null;
        try {
            return UUID.fromString(String.valueOf(raw));
        } catch (Exception e) {
            return null;
        }
    }

    @SuppressWarnings("unchecked")
    private static List<UUID> parseUuidList(Object raw) {
        List<UUID> out = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                UUID id = parseUuid(o);
                if (id != null) out.add(id);
            }
        }
        return out;
    }
}
