package com.vulnscan.engine.ci;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.report.ReportService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.zip.GZIPOutputStream;

/**
 * Wave 52 — SARIF preview/bundle + GitHub Code Scanning push (dry-run default).
 */
@Service
public class SarifCodeScanningService {

    private final ScanJobRepository scanJobRepository;
    private final ReportService reportService;
    private final GateSarifService gateSarifService;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public SarifCodeScanningService(ScanJobRepository scanJobRepository,
                                    ReportService reportService,
                                    GateSarifService gateSarifService,
                                    AuditService auditService) {
        this.scanJobRepository = scanJobRepository;
        this.reportService = reportService;
        this.gateSarifService = gateSarifService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> preview(UUID scanId, String policy) {
        ScanJobEntity job = require(scanId);
        String findingsSarif = reportService.report(scanId, "sarif");
        Map<String, Object> gate = gateSarifService.gateSarif(scanId, policy);
        int findingResults = countResults(findingsSarif);
        int gateResults = 0;
        Object sarif = gate.get("sarif");
        if (sarif instanceof Map<?, ?> m) {
            try {
                gateResults = countResults(mapper.writeValueAsString(m));
            } catch (Exception ignored) {
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scanId", scanId.toString());
        out.put("target", job.getTarget());
        out.put("policy", policy == null || policy.isBlank() ? "release" : policy);
        out.put("findingsSarifBytes", findingsSarif.length());
        out.put("findingsResultCount", findingResults);
        out.put("gateResultCount", gateResults);
        out.put("gatePassed", gate.get("passed"));
        out.put("annotatedFindings", gate.get("annotatedFindings"));
        out.put("ready", status().get("ready"));
        out.put("cue", "SARIF preview — POST /scans/{id}/sarif/push for Code Scanning upload");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> bundle(UUID scanId, String policy) {
        String findingsSarif = reportService.report(scanId, "sarif");
        Map<String, Object> gate = gateSarifService.gateSarif(scanId, policy);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scanId", scanId.toString());
        out.put("policy", policy == null || policy.isBlank() ? "release" : policy);
        out.put("gatePassed", gate.get("passed"));
        try {
            out.put("findingsSarif", mapper.readValue(findingsSarif, Map.class));
        } catch (Exception e) {
            out.put("findingsSarifRaw", findingsSarif);
        }
        out.put("gateSarif", gate.get("sarif"));
        out.put("preferred", "gate"); // default upload artifact
        out.put("cue", "SARIF bundle — findings + gate-annotated documents for CI artifacts");
        return out;
    }

    public Map<String, Object> status() {
        String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("githubTokenConfigured", token != null && !token.isBlank());
        out.put("api", "POST /repos/{owner}/{repo}/code-scanning/sarifs");
        out.put("ready", token != null && !token.isBlank());
        out.put("cue", "Set GITHUB_TOKEN (+ ownerRepo, commitSha, ref) for live Code Scanning push");
        return out;
    }

    @Transactional
    public Map<String, Object> push(UUID scanId, Map<String, Object> body, String actor) {
        require(scanId);
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirm = body != null && Boolean.parseBoolean(String.valueOf(body.get("confirmAction")));
        String policy = body == null || body.get("policy") == null ? "release" : String.valueOf(body.get("policy"));
        String source = body == null || body.get("source") == null ? "gate" : String.valueOf(body.get("source"));
        String ownerRepo = str(body, "ownerRepo");
        String commitSha = firstNonBlank(str(body, "commitSha"), str(body, "sha"));
        String ref = firstNonBlank(str(body, "ref"), "refs/heads/main");
        String toolName = firstNonBlank(str(body, "toolName"), "vulnscan");

        String sarifJson;
        Map<String, Object> gateMeta = null;
        if ("findings".equalsIgnoreCase(source)) {
            sarifJson = reportService.report(scanId, "sarif");
        } else {
            gateMeta = gateSarifService.gateSarif(scanId, policy);
            try {
                sarifJson = mapper.writeValueAsString(gateMeta.get("sarif"));
            } catch (Exception e) {
                throw new IllegalStateException("Cannot serialize gate SARIF: " + e.getMessage(), e);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scanId", scanId.toString());
        out.put("source", source);
        out.put("policy", policy);
        out.put("ownerRepo", ownerRepo);
        out.put("commitSha", commitSha);
        out.put("ref", ref);
        out.put("sarifBytes", sarifJson.length());
        out.put("resultCount", countResults(sarifJson));
        if (gateMeta != null) {
            out.put("gatePassed", gateMeta.get("passed"));
            out.put("annotatedFindings", gateMeta.get("annotatedFindings"));
        }

        if (dryRun || !confirm) {
            out.put("dryRun", true);
            out.put("pushed", false);
            out.put("payloadPreview", Map.of(
                    "tool_name", toolName,
                    "commit_sha", commitSha == null ? "(required)" : commitSha,
                    "ref", ref,
                    "sarifBase64GzipBytes", gzipBase64(sarifJson).length()
            ));
            out.put("cue", "Code Scanning push dry-run — set dryRun=false, confirmAction=true, ownerRepo, commitSha");
            auditService.record("SARIF_PUSH_PLAN", actor, "ScanJob", scanId.toString(),
                    "source=" + source + " bytes=" + sarifJson.length());
            return out;
        }

        String token = firstEnv("GITHUB_TOKEN", "GH_TOKEN");
        if (token == null || token.isBlank()) {
            out.put("pushed", false);
            out.put("error", "GITHUB_TOKEN required for live push");
            return out;
        }
        if (ownerRepo == null || !ownerRepo.contains("/") || commitSha == null || commitSha.isBlank()) {
            out.put("pushed", false);
            out.put("error", "ownerRepo and commitSha required for live push");
            return out;
        }

        try {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("commit_sha", commitSha);
            payload.put("ref", ref);
            payload.put("sarif", gzipBase64(sarifJson));
            payload.put("tool_name", toolName);
            String url = "https://api.github.com/repos/" + ownerRepo + "/code-scanning/sarifs";
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(60))
                    .header("Authorization", "Bearer " + token)
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", "2022-11-28")
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(payload)))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            out.put("dryRun", false);
            out.put("pushed", resp.statusCode() >= 200 && resp.statusCode() < 300);
            out.put("httpStatus", resp.statusCode());
            out.put("responseSnippet", resp.body() == null ? ""
                    : resp.body().substring(0, Math.min(300, resp.body().length())));
            auditService.record("SARIF_PUSH", actor, "ScanJob", scanId.toString(),
                    "status=" + resp.statusCode() + " repo=" + ownerRepo);
            out.put("cue", "GitHub Code Scanning SARIF upload attempted");
            out.put("at", Instant.now().toString());
            return out;
        } catch (Exception e) {
            out.put("pushed", false);
            out.put("error", e.getMessage());
            out.put("cue", "Code Scanning push failed");
            return out;
        }
    }

    private ScanJobEntity require(UUID scanId) {
        return scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
    }

    private int countResults(String sarifJson) {
        try {
            var root = mapper.readTree(sarifJson);
            int n = 0;
            if (root.path("runs").isArray()) {
                for (var run : root.path("runs")) {
                    if (run.path("results").isArray()) n += run.path("results").size();
                }
            }
            return n;
        } catch (Exception e) {
            return 0;
        }
    }

    private static String gzipBase64(String json) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            try (GZIPOutputStream gzip = new GZIPOutputStream(bos)) {
                gzip.write(json.getBytes(StandardCharsets.UTF_8));
            }
            return Base64.getEncoder().encodeToString(bos.toByteArray());
        } catch (Exception e) {
            throw new IllegalStateException("gzip failed: " + e.getMessage(), e);
        }
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static String firstEnv(String a, String b) {
        String v = System.getenv(a);
        if (v != null && !v.isBlank()) return v;
        v = System.getenv(b);
        return v == null || v.isBlank() ? null : v;
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) return a;
        return b;
    }
}
