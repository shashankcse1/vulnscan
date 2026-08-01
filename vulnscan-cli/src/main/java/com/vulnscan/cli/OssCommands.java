package com.vulnscan.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.agent.AgentPolicyService;
import com.vulnscan.engine.cnapp.ContinuousCnappService;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import com.vulnscan.engine.service.ScanService;
import org.springframework.shell.standard.ShellComponent;
import org.springframework.shell.standard.ShellMethod;
import org.springframework.shell.standard.ShellOption;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * Small additional OSS-depth CLI surface (wave 2/4): IMPORT-from-file shortcut, registry
 * quick-scan, agent coverage policy pack discovery, continuous-pipeline status, and
 * remote-server ({@code --server}/{@code --apiKey}) reads for the issues queue and compliance
 * summary. Kept separate from {@link ScanCommands} so its constructor doesn't have to grow.
 *
 * <p>Two calling styles are used side by side, matching how the CLI actually runs in practice:
 * <ul>
 *   <li><b>Local (in-process):</b> {@code import-file}, {@code policies-agents},
 *       {@code registry-scan}, {@code continuous-status} call engine services directly —
 *       the CLI embeds the same engine/JPA beans as the server (its own H2 by default), so
 *       there is no existing HTTP remote pattern for these to reuse.</li>
 *   <li><b>Remote (HTTP):</b> {@code issues} and {@code compliance-summary} talk to a running
 *       VulnScan server over {@code java.net.http.HttpClient} with {@code --server}/
 *       {@code --apiKey} options, mirroring {@code VulnScanClient} in the JetBrains IDE plugin
 *       ({@code ide/jetbrains/.../VulnScanClient.java}) — the closest existing "remote CLI"
 *       pattern in this codebase.</li>
 * </ul>
 */
@ShellComponent
public class OssCommands {

    private final ScanService scanService;
    private final AgentPolicyService agentPolicyService;
    private final ContinuousCnappService continuousCnappService;
    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public OssCommands(ScanService scanService,
                       AgentPolicyService agentPolicyService,
                       ContinuousCnappService continuousCnappService,
                       QualityGatePolicyLoader qualityGatePolicyLoader) {
        this.scanService = scanService;
        this.agentPolicyService = agentPolicyService;
        this.continuousCnappService = continuousCnappService;
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
    }

    @ShellMethod(key = "import-file", value = "Import a saved scanner report (SARIF/Trivy/Grype/Checkov/Prowler/kube-bench/kube-hunter/Semgrep/Falco JSON)")
    public String importFile(
            @ShellOption(help = "Path to the JSON report file") String path,
            @ShellOption(defaultValue = "", help = "Optional explicit format; auto-detected when blank") String format
    ) {
        Map<String, String> options = new HashMap<>();
        if (!format.isBlank()) {
            options.put("format", format);
        }
        ScanJobEntity job = scanService.createAndRun(ScanTargetType.IMPORT, path, options);
        return "importId=" + job.getId()
                + " status=" + job.getStatus()
                + " findings=" + job.getFindings().size()
                + (job.getErrorMessage() == null ? "" : " error=" + job.getErrorMessage());
    }

    @ShellMethod(key = "policies-agents", value = "List installed agent coverage policy packs as JSON")
    public String policiesAgents() throws Exception {
        Map<String, Object> out = new HashMap<>();
        out.put("policyDir", agentPolicyService.policyDir());
        out.put("defaultPack", agentPolicyService.defaultPack());
        out.put("packs", agentPolicyService.listPacks());
        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(out);
    }

    @ShellMethod(key = "quality-gates", value = "List bundled SonarQube-style quality-gate policies as JSON")
    public String qualityGates() throws Exception {
        Map<String, Object> out = new HashMap<>();
        out.put("policies", qualityGatePolicyLoader.listBundled());
        out.put("cue", "Use scan --gate --gate-policy release|strict");
        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(out);
    }

    /**
     * Local quick-start registry scan, mirroring {@code POST /api/v1/registries/scan}
     * ({@link com.vulnscan.server.api.AgentPolicyController} isn't reachable from this module,
     * so this calls {@link ScanService} directly the same way that controller does).
     */
    @ShellMethod(key = "registry-scan", value = "Scan a container registry image (e.g. docker.io/library/alpine:latest)")
    public String registryScan(
            @ShellOption(help = "Registry image reference") String target,
            @ShellOption(defaultValue = "", help = "Optional tags, e.g. team:security") String tags,
            @ShellOption(defaultValue = "true", help = "Wait for the scan to finish before returning") boolean wait
    ) {
        Map<String, String> options = new HashMap<>();
        if (!tags.isBlank()) {
            options.put("tags", tags);
        }
        if (wait) {
            ScanJobEntity job = scanService.createAndRun(ScanTargetType.REGISTRY, target, options);
            return "scanId=" + job.getId()
                    + " status=" + job.getStatus()
                    + " findings=" + job.getFindings().size()
                    + (job.getErrorMessage() == null ? "" : " error=" + job.getErrorMessage());
        }
        ScanJobEntity job = scanService.createScan(ScanTargetType.REGISTRY, target, options);
        scanService.executeAsync(job.getId());
        return "scanId=" + job.getId() + " status=" + job.getStatus() + " (running async)";
    }

    /**
     * Local status read, mirroring {@code GET /api/v1/cnapp/continuous/status}
     * ({@link ContinuousCnappService#status()} is the same bean the server controller calls).
     */
    @ShellMethod(key = "continuous-status", value = "Show which VULNSCAN_CONTINUOUS_* pipelines are armed and their owned schedules, as JSON")
    public String continuousStatus() throws Exception {
        return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(continuousCnappService.status());
    }

    /**
     * Remote read of the CNAPP issues queue ({@code GET /api/v1/cnapp/issues}) from a running
     * VulnScan server. Uses the same {@code --server}/{@code --apiKey} pattern as
     * {@code compliance-summary} below; {@code apiKey} falls back to {@code VULNSCAN_API_KEY}
     * when blank, matching how {@code VulnScanClient} (JetBrains plugin) resolves credentials.
     */
    @ShellMethod(key = "issues", value = "Fetch the CNAPP issues queue from a remote VulnScan server (HTTP)")
    public String issues(
            @ShellOption(defaultValue = "http://localhost:8080", help = "Base URL of the VulnScan server") String server,
            @ShellOption(defaultValue = "", help = "X-API-Key; falls back to VULNSCAN_API_KEY env var") String apiKey
    ) throws Exception {
        return httpGetJson(server, "/api/v1/cnapp/issues", apiKey);
    }

    /**
     * Remote read of the compliance summary ({@code GET /api/v1/compliance/summary}) from a
     * running VulnScan server.
     */
    @ShellMethod(key = "compliance-summary", value = "Fetch the compliance pack summary from a remote VulnScan server (HTTP)")
    public String complianceSummary(
            @ShellOption(defaultValue = "http://localhost:8080", help = "Base URL of the VulnScan server") String server,
            @ShellOption(defaultValue = "", help = "X-API-Key; falls back to VULNSCAN_API_KEY env var") String apiKey
    ) throws Exception {
        return httpGetJson(server, "/api/v1/compliance/summary", apiKey);
    }

    @ShellMethod(key = "daily-digest", value = "Fetch the CISO daily digest from a remote VulnScan server (HTTP)")
    public String dailyDigest(
            @ShellOption(defaultValue = "http://localhost:8080", help = "Base URL of the VulnScan server") String server,
            @ShellOption(defaultValue = "", help = "X-API-Key; falls back to VULNSCAN_API_KEY env var") String apiKey
    ) throws Exception {
        return httpGetJson(server, "/api/v1/cnapp/digest/daily", apiKey);
    }

    @ShellMethod(key = "detect-run", value = "Trigger a Detect continuous tick (digest + toxic + webhook) on a remote server")
    public String detectRun(
            @ShellOption(defaultValue = "http://localhost:8080", help = "Base URL of the VulnScan server") String server,
            @ShellOption(defaultValue = "", help = "X-API-Key; falls back to VULNSCAN_API_KEY env var") String apiKey
    ) throws Exception {
        return httpPostJson(server, "/api/v1/cnapp/detect/continuous/run", apiKey);
    }

    private String httpGetJson(String server, String path, String apiKey) throws Exception {
        String base = server == null || server.isBlank() ? "http://localhost:8080" : server;
        if (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String key = apiKey == null || apiKey.isBlank()
                ? System.getenv().getOrDefault("VULNSCAN_API_KEY", "")
                : apiKey;
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(base + path))
                .timeout(Duration.ofSeconds(30))
                .header("Accept", "application/json")
                .GET();
        if (!key.isBlank()) {
            builder.header("X-API-Key", key);
        }
        HttpResponse<String> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() >= 400) {
            return "HTTP " + response.statusCode() + " from " + base + path + ": " + response.body();
        }
        try {
            Object parsed = mapper.readValue(response.body(), Object.class);
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(parsed);
        } catch (Exception e) {
            return response.body();
        }
    }

    private String httpPostJson(String server, String path, String apiKey) throws Exception {
        String base = server == null || server.isBlank() ? "http://localhost:8080" : server;
        if (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        String key = apiKey == null || apiKey.isBlank()
                ? System.getenv().getOrDefault("VULNSCAN_API_KEY", "")
                : apiKey;
        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(URI.create(base + path))
                .timeout(Duration.ofSeconds(60))
                .header("Accept", "application/json")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString("{}"));
        if (!key.isBlank()) {
            builder.header("X-API-Key", key);
        }
        HttpResponse<String> response = http.send(builder.build(), HttpResponse.BodyHandlers.ofString());
        if (response.statusCode() >= 400) {
            return "HTTP " + response.statusCode() + " from " + base + path + ": " + response.body();
        }
        try {
            Object parsed = mapper.readValue(response.body(), Object.class);
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(parsed);
        } catch (Exception e) {
            return response.body();
        }
    }
}
