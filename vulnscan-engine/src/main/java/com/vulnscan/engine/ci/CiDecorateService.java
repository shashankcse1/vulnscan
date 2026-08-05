package com.vulnscan.engine.ci;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.compliance.EuEvidenceGapGateService;
import com.vulnscan.engine.policy.OpaGateService;
import com.vulnscan.engine.policy.QualityGateEvaluator;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 37/44 — CI decoration: GitHub Check/PR, GitLab MR, Bitbucket PR comment, Gitea issue comment.
 * dryRun default (no live write without confirmAction).
 */
@Service
public class CiDecorateService {

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final QualityGateEvaluator qualityGateEvaluator;
    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final OpaGateService opaGateService;
    private final ObjectProvider<EuEvidenceGapGateService> euEvidenceGapGateProvider;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public CiDecorateService(ScanJobRepository scanJobRepository,
                             FindingRepository findingRepository,
                             QualityGateEvaluator qualityGateEvaluator,
                             QualityGatePolicyLoader qualityGatePolicyLoader,
                             OpaGateService opaGateService,
                             ObjectProvider<EuEvidenceGapGateService> euEvidenceGapGateProvider,
                             AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.qualityGateEvaluator = qualityGateEvaluator;
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
        this.opaGateService = opaGateService;
        this.euEvidenceGapGateProvider = euEvidenceGapGateProvider;
        this.auditService = auditService;
    }

    public Map<String, Object> decorate(UUID scanId, Map<String, Object> body, String actor) {
        ScanJobEntity job = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        List<FindingEntity> findings = findingRepository.findByScanJobId(scanId);
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String provider = body == null || body.get("provider") == null
                ? "github" : String.valueOf(body.get("provider")).trim().toLowerCase(Locale.ROOT);
        String policy = body == null || body.get("policy") == null ? "release" : String.valueOf(body.get("policy"));
        boolean useOpa = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("opa", "true")));
        boolean euEvidenceGate = body != null
                && Boolean.parseBoolean(String.valueOf(body.getOrDefault("euEvidenceGate", "false")));

        var loaded = qualityGatePolicyLoader.loadByName(policy);
        var gate = qualityGateEvaluator.evaluate(findings, loaded.options());
        Map<String, Object> opa = useOpa ? opaGateService.evaluate(findings, policy) : Map.of("passed", true);
        boolean passed = gate.passed() && Boolean.TRUE.equals(opa.get("passed"));

        Map<String, Object> euGate = Map.of();
        if (euEvidenceGate) {
            EuEvidenceGapGateService gapGate = euEvidenceGapGateProvider.getIfAvailable();
            if (gapGate != null) {
                euGate = gapGate.evaluate(Map.of("dryRun", true, "maxGaps",
                        body.get("maxGaps") == null ? 0 : body.get("maxGaps"),
                        "failOn", body.get("failOn") == null ? List.of("CRA", "NIS2") : body.get("failOn")),
                        job.getTenantId(), actor);
                if (!Boolean.TRUE.equals(euGate.get("passed"))) {
                    passed = false;
                }
            }
        }

        String summary = buildSummary(job, findings, passed, gate.violations(), opa);
        if (euEvidenceGate && !euGate.isEmpty()) {
            summary = summary + "\nCRA/NIS2 evidence gaps: " + euGate.getOrDefault("gapCount", 0)
                    + " (passed=" + euGate.get("passed") + ")";
        }
        Map<String, Object> plan = new LinkedHashMap<>();
        plan.put("scanId", scanId.toString());
        plan.put("provider", provider);
        plan.put("passed", passed);
        plan.put("dryRun", dryRun);
        plan.put("summary", summary);
        plan.put("gateViolations", gate.violations());
        plan.put("opaViolations", opa.getOrDefault("violations", List.of()));
        if (!euGate.isEmpty()) plan.put("euEvidenceGate", euGate);
        plan.put("findingCount", findings.size());
        plan.put("critical", findings.stream().filter(f -> f.getSeverity() == Severity.CRITICAL).count());
        plan.put("high", findings.stream().filter(f -> f.getSeverity() == Severity.HIGH).count());
        plan.put("annotations", buildAnnotations(findings, policy, passed));

        if (dryRun) {
            plan.put("status", "PLANNED");
            plan.put("cue", "CI decorate dry-run — providers: github|gitlab|bitbucket|gitea; set dryRun=false + confirmAction");
            auditService.record("CI_DECORATE_PLAN", actor, "ScanJob", scanId.toString(),
                    "provider=" + provider + " passed=" + passed, null);
            return plan;
        }
        if (body == null || !Boolean.parseBoolean(String.valueOf(body.get("confirmAction")))) {
            throw new IllegalArgumentException("Live decorate requires confirmAction=true");
        }

        Map<String, Object> posted = switch (provider) {
            case "gitlab" -> postGitLab(body, summary, passed);
            case "bitbucket" -> postBitbucket(body, summary, passed);
            case "gitea" -> postGitea(body, summary, passed);
            default -> postGitHub(body, summary, passed);
        };
        plan.putAll(posted);
        plan.put("status", "POSTED");
        plan.put("cue", "CI decoration posted");
        auditService.record("CI_DECORATE", actor, "ScanJob", scanId.toString(),
                "provider=" + provider + " passed=" + passed, null);
        return plan;
    }

    private String buildSummary(ScanJobEntity job, List<FindingEntity> findings,
                                boolean passed, List<String> violations, Map<String, Object> opa) {
        StringBuilder sb = new StringBuilder();
        sb.append("### VulnScan CI gate — ").append(passed ? "✅ PASS" : "❌ FAIL").append("\n\n");
        sb.append("- Scan: `").append(job.getId()).append("`\n");
        sb.append("- Findings: ").append(findings.size()).append("\n");
        if (violations != null && !violations.isEmpty()) {
            sb.append("- Gate violations:\n");
            for (String v : violations) sb.append("  - ").append(v).append("\n");
        }
        Object opaViol = opa.get("violations");
        if (opaViol instanceof List<?> list && !list.isEmpty()) {
            sb.append("- OPA violations:\n");
            for (Object v : list) sb.append("  - ").append(v).append("\n");
        }
        List<FindingEntity> top = findings.stream()
                .sorted((a, b) -> Integer.compare(sevRank(a.getSeverity()), sevRank(b.getSeverity())))
                .limit(8)
                .toList();
        if (!top.isEmpty()) {
            sb.append("\n**Top findings**\n");
            for (FindingEntity f : top) {
                sb.append("- [").append(f.getSeverity()).append("] ")
                        .append(f.getTitle() == null ? f.getFingerprint() : f.getTitle()).append("\n");
            }
        }
        return sb.toString();
    }

    private Map<String, Object> postGitHub(Map<String, Object> body, String summary, boolean passed) throws RuntimeException {
        String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
        String ownerRepo = str(body, "ownerRepo");
        String sha = str(body, "sha");
        String prNumber = str(body, "prNumber");
        if (token == null || ownerRepo == null || !ownerRepo.contains("/")) {
            return Map.of("posted", false, "error", "GITHUB_TOKEN + ownerRepo required for live GitHub decorate");
        }
        List<Map<String, Object>> actions = new ArrayList<>();
        try {
            if (sha != null && !sha.isBlank()) {
                Map<String, Object> check = new LinkedHashMap<>();
                check.put("name", "VulnScan");
                check.put("head_sha", sha);
                check.put("status", "completed");
                check.put("conclusion", passed ? "success" : "failure");
                check.put("output", Map.of("title", passed ? "VulnScan passed" : "VulnScan failed",
                        "summary", summary));
                String url = "https://api.github.com/repos/" + ownerRepo + "/check-runs";
                int code = httpJson("POST", url, token, check);
                actions.add(Map.of("type", "check-run", "httpStatus", code));
            }
            if (prNumber != null && !prNumber.isBlank()) {
                Map<String, Object> comment = Map.of("body", summary);
                String url = "https://api.github.com/repos/" + ownerRepo + "/issues/" + prNumber + "/comments";
                int code = httpJson("POST", url, token, comment);
                actions.add(Map.of("type", "pr-comment", "httpStatus", code));
            }
        } catch (Exception e) {
            return Map.of("posted", false, "error", e.getMessage(), "actions", actions);
        }
        return Map.of("posted", true, "actions", actions);
    }

    private Map<String, Object> postGitLab(Map<String, Object> body, String summary, boolean passed) {
        String token = firstEnv("GITLAB_TOKEN", "GITLAB_PRIVATE_TOKEN");
        String projectId = str(body, "projectId");
        String mrIid = str(body, "mrIid");
        String base = System.getenv().getOrDefault("GITLAB_URL", "https://gitlab.com");
        if (token == null || projectId == null || mrIid == null) {
            return Map.of("posted", false, "error", "GITLAB_TOKEN + projectId + mrIid required");
        }
        try {
            Map<String, Object> note = Map.of("body", summary + "\n\n_status: " + (passed ? "pass" : "fail") + "_");
            String url = base.replaceAll("/+$", "") + "/api/v4/projects/" + projectId + "/merge_requests/" + mrIid + "/notes";
            int code = httpJson("POST", url, token, note, "PRIVATE-TOKEN");
            return Map.of("posted", code >= 200 && code < 300, "httpStatus", code, "type", "mr-note");
        } catch (Exception e) {
            return Map.of("posted", false, "error", e.getMessage());
        }
    }

    /** Wave 44 — Bitbucket Cloud PR comment. */
    private Map<String, Object> postBitbucket(Map<String, Object> body, String summary, boolean passed) {
        String user = firstEnv("BITBUCKET_USERNAME", "BB_USER");
        String token = firstEnv("BITBUCKET_TOKEN", "BITBUCKET_APP_PASSWORD");
        String workspace = str(body, "workspace");
        String repoSlug = str(body, "repoSlug");
        String prId = str(body, "prId");
        if (user == null || token == null || workspace == null || repoSlug == null || prId == null) {
            return Map.of("posted", false, "error",
                    "BITBUCKET_USERNAME/TOKEN + workspace + repoSlug + prId required");
        }
        try {
            Map<String, Object> comment = Map.of("content", Map.of("raw",
                    summary + "\n\n_status: " + (passed ? "pass" : "fail") + "_"));
            String url = "https://api.bitbucket.org/2.0/repositories/" + workspace + "/" + repoSlug
                    + "/pullrequests/" + prId + "/comments";
            String basic = java.util.Base64.getEncoder()
                    .encodeToString((user + ":" + token).getBytes(StandardCharsets.UTF_8));
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(20))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Basic " + basic)
                    .header("User-Agent", "vulnscan-ci-decorate")
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(comment)))
                    .build();
            int code = http.send(req, HttpResponse.BodyHandlers.ofString()).statusCode();
            return Map.of("posted", code >= 200 && code < 300, "httpStatus", code, "type", "bb-pr-comment");
        } catch (Exception e) {
            return Map.of("posted", false, "error", e.getMessage());
        }
    }

    /** Wave 44 — Gitea PR/issue comment (GitHub-compatible API). */
    private Map<String, Object> postGitea(Map<String, Object> body, String summary, boolean passed) {
        String token = firstEnv("GITEA_TOKEN", "GITEA_ACCESS_TOKEN");
        String base = System.getenv().getOrDefault("GITEA_URL", "https://gitea.com");
        String ownerRepo = str(body, "ownerRepo");
        String prNumber = str(body, "prNumber");
        if (token == null || ownerRepo == null || !ownerRepo.contains("/") || prNumber == null) {
            return Map.of("posted", false, "error", "GITEA_TOKEN + ownerRepo + prNumber required");
        }
        try {
            Map<String, Object> comment = Map.of("body",
                    summary + "\n\n_status: " + (passed ? "pass" : "fail") + "_");
            String url = base.replaceAll("/+$", "") + "/api/v1/repos/" + ownerRepo
                    + "/issues/" + prNumber + "/comments";
            int code = httpJson("POST", url, token, comment, "token");
            return Map.of("posted", code >= 200 && code < 300, "httpStatus", code, "type", "gitea-pr-comment");
        } catch (Exception e) {
            return Map.of("posted", false, "error", e.getMessage());
        }
    }

    private List<Map<String, Object>> buildAnnotations(List<FindingEntity> findings, String policy, boolean passed) {
        List<Map<String, Object>> ann = new ArrayList<>();
        Map<String, Object> gateAnn = new LinkedHashMap<>();
        gateAnn.put("path", ".vulnscan-gate");
        gateAnn.put("start_line", 1);
        gateAnn.put("end_line", 1);
        gateAnn.put("annotation_level", passed ? "notice" : "failure");
        gateAnn.put("message", "VulnScan gate " + (passed ? "PASSED" : "FAILED") + " policy=" + policy);
        gateAnn.put("title", "VulnScan " + policy);
        ann.add(gateAnn);
        for (FindingEntity f : findings) {
            if (ann.size() >= 12) break;
            if (f.getSeverity() != Severity.CRITICAL && f.getSeverity() != Severity.HIGH) continue;
            if (f.getLocation() == null || f.getLocation().isBlank()) continue;
            String[] parts = f.getLocation().split(":");
            Map<String, Object> a = new LinkedHashMap<>();
            a.put("path", parts[0]);
            int line = 1;
            if (parts.length > 1) {
                try { line = Integer.parseInt(parts[1].replaceAll("\\D.*", "")); } catch (Exception ignored) {}
            }
            a.put("start_line", line);
            a.put("end_line", line);
            a.put("annotation_level", f.getSeverity() == Severity.CRITICAL ? "failure" : "warning");
            a.put("message", f.getTitle() == null ? f.getFingerprint() : f.getTitle());
            a.put("title", f.getSeverity() + " " + (f.getCategory() == null ? "" : f.getCategory().name()));
            ann.add(a);
        }
        return ann;
    }

    private int httpJson(String method, String url, String token, Object body) throws Exception {
        return httpJson(method, url, token, body, "Bearer");
    }

    private int httpJson(String method, String url, String token, Object body, String authStyle) throws Exception {
        String json = mapper.writeValueAsString(body);
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(20))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("User-Agent", "vulnscan-ci-decorate");
        if ("PRIVATE-TOKEN".equals(authStyle)) {
            b.header("PRIVATE-TOKEN", token);
        } else if ("token".equals(authStyle)) {
            b.header("Authorization", "token " + token);
        } else {
            b.header("Authorization", "Bearer " + token);
        }
        if ("POST".equalsIgnoreCase(method)) {
            b.POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        } else {
            b.method(method, HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8));
        }
        HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        return resp.statusCode();
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String firstEnv(String... keys) {
        for (String k : keys) {
            String v = System.getenv(k);
            if (v != null && !v.isBlank()) return v;
        }
        return null;
    }

    private static int sevRank(Severity s) {
        if (s == null) return 99;
        return s.ordinal();
    }
}
