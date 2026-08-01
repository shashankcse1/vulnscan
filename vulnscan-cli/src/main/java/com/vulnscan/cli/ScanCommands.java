package com.vulnscan.cli;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.engine.discovery.AzureDevOpsDiscoveryClient;
import com.vulnscan.engine.discovery.BitbucketDiscoveryClient;
import com.vulnscan.engine.discovery.GitHubDiscoveryClient;
import com.vulnscan.engine.discovery.GitLabDiscoveryClient;
import com.vulnscan.engine.discovery.RepoDiscoveryService;
import com.vulnscan.engine.edr.EdrConsoleService;
import com.vulnscan.engine.edr.EdrDeepConsoleService;
import com.vulnscan.engine.policy.QualityGateEvaluator;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import com.vulnscan.engine.report.ReportService;
import com.vulnscan.engine.service.CoverageService;
import com.vulnscan.engine.service.MetricsService;
import com.vulnscan.engine.service.ScanService;
import org.springframework.shell.standard.ShellComponent;
import org.springframework.shell.standard.ShellMethod;
import org.springframework.shell.standard.ShellOption;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@ShellComponent
public class ScanCommands {

    private final ScanService scanService;
    private final RepoDiscoveryService discoveryService;
    private final GitHubDiscoveryClient gitHubDiscoveryClient;
    private final GitLabDiscoveryClient gitLabDiscoveryClient;
    private final BitbucketDiscoveryClient bitbucketDiscoveryClient;
    private final AzureDevOpsDiscoveryClient azureDevOpsDiscoveryClient;
    private final MetricsService metricsService;
    private final QualityGateEvaluator qualityGateEvaluator;
    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final ReportService reportService;
    private final CoverageService coverageService;
    private final EdrConsoleService edrConsoleService;
    private final EdrDeepConsoleService edrDeepConsoleService;

    public ScanCommands(ScanService scanService,
                        RepoDiscoveryService discoveryService,
                        GitHubDiscoveryClient gitHubDiscoveryClient,
                        GitLabDiscoveryClient gitLabDiscoveryClient,
                        BitbucketDiscoveryClient bitbucketDiscoveryClient,
                        AzureDevOpsDiscoveryClient azureDevOpsDiscoveryClient,
                        MetricsService metricsService,
                        QualityGateEvaluator qualityGateEvaluator,
                        QualityGatePolicyLoader qualityGatePolicyLoader,
                        ReportService reportService,
                        CoverageService coverageService,
                        EdrConsoleService edrConsoleService,
                        EdrDeepConsoleService edrDeepConsoleService) {
        this.scanService = scanService;
        this.discoveryService = discoveryService;
        this.gitHubDiscoveryClient = gitHubDiscoveryClient;
        this.gitLabDiscoveryClient = gitLabDiscoveryClient;
        this.bitbucketDiscoveryClient = bitbucketDiscoveryClient;
        this.azureDevOpsDiscoveryClient = azureDevOpsDiscoveryClient;
        this.metricsService = metricsService;
        this.qualityGateEvaluator = qualityGateEvaluator;
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
        this.reportService = reportService;
        this.coverageService = coverageService;
        this.edrConsoleService = edrConsoleService;
        this.edrDeepConsoleService = edrDeepConsoleService;
    }

    @ShellMethod(key = "cnapp-refresh", value = "CNAPP pipeline: CLOUD_INVENTORY (auto enrich graph + code-to-cloud lineage)")
    public String cnappRefresh(
            @ShellOption(help = "aws[:region] | azure[:subscription] | gcp[:project]") String target,
            @ShellOption(defaultValue = "") String profile
    ) {
        return scan("CLOUD_INVENTORY", target, true, "", "", "", "", "", profile, false, false, "release");
    }

    @ShellMethod(key = "agentless-sync", value = "Phase A agentless: Inspector / Defender / SCC → bind inventory + HostVuln + path toxic")
    public String agentlessSync(
            @ShellOption(help = "aws[:region] | azure | gcp[:project]") String target,
            @ShellOption(defaultValue = "") String profile
    ) {
        return scan("AGENTLESS", target, true, "", "", "", "", "", profile, false, false, "release");
    }

    @ShellMethod(key = "image-agentless-sync", value = "Phase B image agentless: ECR/ACR/GAR digests → workload bind → SBOM/CVE join + path toxic")
    public String imageAgentlessSync(
            @ShellOption(help = "aws[:region] | azure | gcp[:project]") String target,
            @ShellOption(defaultValue = "") String profile
    ) {
        return scan("IMAGE_AGENTLESS", target, true, "", "", "", "", "", profile, false, false, "release");
    }

    @ShellMethod(key = "edr-sync", value = "EDR live + deep sync (CrowdStrike / Defender devices, Spotlight, incidents, IOCs, policies)")
    public String edrSync(
            @ShellOption(defaultValue = "auto", help = "auto | crowdstrike | defender") String provider
    ) {
        Map<String, Object> live = edrConsoleService.syncLive(provider);
        Map<String, Object> deep = edrDeepConsoleService.syncDeep(provider);
        return "EDR sync provider=" + provider
                + " live=" + live.keySet()
                + " deepIncidents=" + deep.getOrDefault("incidentsGrouped", 0)
                + " deepIocs=" + deep.getOrDefault("iocsExtracted", 0)
                + " coverage=" + edrDeepConsoleService.coverage();
    }

    @ShellMethod(key = "snapshot-agentless-sync", value = "Phase C snapshot agentless: EBS/Azure/GCP disks+snapshots (read-only) → bind compute + optional Trivy fs")
    public String snapshotAgentlessSync(
            @ShellOption(help = "aws[:region] | azure | gcp[:project]") String target,
            @ShellOption(defaultValue = "") String profile,
            @ShellOption(defaultValue = "false", help = "Opt-in Trivy fs scan of operator-mounted root") boolean scanFilesystem,
            @ShellOption(defaultValue = "", help = "Absolute path to read-only snapshot mount") String mountPath,
            @ShellOption(defaultValue = "", help = "Optional volume/snapshot asset id or external id to bind CVEs") String bindAsset
    ) {
        ScanTargetType targetType = ScanTargetType.SNAPSHOT_AGENTLESS;
        Map<String, String> options = new HashMap<>();
        options.put("ownedTarget", "true");
        if (!profile.isBlank()) options.put("profile", profile);
        if (scanFilesystem) options.put("scanFilesystem", "true");
        if (!mountPath.isBlank()) options.put("mountPath", mountPath);
        if (!bindAsset.isBlank()) options.put("bindAsset", bindAsset);
        var job = scanService.createAndRun(targetType, target, options);
        return "SNAPSHOT_AGENTLESS job " + job.getId() + " status=" + job.getStatus()
                + " findings=" + (job.getFindings() == null ? 0 : job.getFindings().size());
    }

    @ShellMethod(key = "scan", value = "Run a vulnerability scan")
    public String scan(
            @ShellOption(help = "CODE|SECRETS|CONTAINER|…|CLOUD_INVENTORY|CIEM|DSPM|AGENTLESS|IMAGE_AGENTLESS|SNAPSHOT_AGENTLESS|KUBERNETES|IMPORT") String type,
            @ShellOption String target,
            @ShellOption(defaultValue = "false") boolean ownedTarget,
            @ShellOption(defaultValue = "") String ports,
            @ShellOption(defaultValue = "") String tags,
            @ShellOption(defaultValue = "") String baseUrl,
            @ShellOption(defaultValue = "") String format,
            @ShellOption(defaultValue = "") String region,
            @ShellOption(defaultValue = "") String profile,
            @ShellOption(defaultValue = "true") boolean gate,
            @ShellOption(defaultValue = "false") boolean blockUnsignedImages,
            @ShellOption(defaultValue = "release", help = "Wave 31 YAML policy: release|strict or path to .yaml") String gatePolicy
    ) {
        ScanTargetType targetType = ScanTargetType.valueOf(type.trim().toUpperCase().replace('-', '_'));
        Map<String, String> options = new HashMap<>();
        if (ownedTarget) {
            options.put("ownedTarget", "true");
        }
        if (!ports.isBlank()) {
            options.put("ports", ports);
        }
        if (!tags.isBlank()) {
            options.put("tags", tags);
        }
        if (!baseUrl.isBlank()) {
            options.put("baseUrl", baseUrl);
        }
        if (!format.isBlank()) {
            options.put("format", format);
        }
        if (!region.isBlank()) {
            options.put("region", region);
        }
        if (!profile.isBlank()) {
            options.put("profile", profile);
        }
        ScanJobEntity job = scanService.createAndRun(targetType, target, options);
        StringBuilder sb = new StringBuilder();
        sb.append("scanId=").append(job.getId())
                .append(" status=").append(job.getStatus())
                .append(" engine=").append(job.getEnginesUsed())
                .append(" findings=").append(job.getFindings().size())
                .append('\n');
        if (job.getErrorMessage() != null) {
            sb.append("error=").append(job.getErrorMessage()).append('\n');
        }
        Map<Severity, Long> bySev = new HashMap<>();
        for (FindingEntity f : job.getFindings()) {
            bySev.merge(f.getSeverity(), 1L, Long::sum);
        }
        sb.append("severityCounts=").append(bySev).append('\n');
        if (gate && job.getStatus().name().equals("COMPLETED")) {
            QualityGatePolicyLoader.LoadedPolicy loaded;
            Path policyPath = Path.of(gatePolicy);
            if (Files.isRegularFile(policyPath)) {
                loaded = qualityGatePolicyLoader.loadFromPath(policyPath);
            } else {
                loaded = qualityGatePolicyLoader.loadByName(gatePolicy);
            }
            QualityGateEvaluator.GateOptions opts = loaded.options();
            if (blockUnsignedImages) {
                opts = new QualityGateEvaluator.GateOptions(
                        opts.failAtOrAbove(), opts.failCategories(), opts.maxCritical(), true);
            }
            var result = qualityGateEvaluator.evaluate(job.getFindings(), opts);
            sb.append("qualityGate=").append(result.passed() ? "PASSED" : "FAILED")
                    .append(" policy=").append(loaded.name());
            if (opts.blockUnsignedImages()) sb.append(" blockUnsignedImages=true");
            sb.append('\n');
            if (!result.passed()) {
                result.violations().stream().limit(10).forEach(v -> sb.append(" - ").append(v).append('\n'));
            }
        }
        return sb.toString();
    }

    @ShellMethod(key = "status", value = "Show scan status")
    public String status(String scanId) {
        return scanService.get(UUID.fromString(scanId))
                .map(j -> j.getId() + " " + j.getStatus() + " engine=" + j.getEnginesUsed()
                        + " findings=" + j.getFindings().size()
                        + (j.getErrorMessage() == null ? "" : " error=" + j.getErrorMessage()))
                .orElse("Scan not found");
    }

    @ShellMethod(key = "findings", value = "List findings for a scan")
    public String findings(String scanId) {
        List<FindingEntity> list = scanService.findings(UUID.fromString(scanId));
        StringBuilder sb = new StringBuilder();
        for (FindingEntity f : list) {
            sb.append(f.getSeverity()).append('\t')
                    .append(f.getRiskScore()).append('\t')
                    .append(f.getCategory()).append('\t')
                    .append(f.getTitle()).append('\t')
                    .append(f.getLocation()).append('\t')
                    .append(f.getEngineUsed()).append('\n');
        }
        return sb.isEmpty() ? "No findings" : sb.toString();
    }

    @ShellMethod(key = "report", value = "Export a scan report (json|sarif|html|sbom)")
    public String report(
            @ShellOption String scanId,
            @ShellOption(defaultValue = "json") String format,
            @ShellOption(defaultValue = "") String out
    ) throws Exception {
        String body = reportService.report(UUID.fromString(scanId), format);
        if (!out.isBlank()) {
            Path path = Path.of(out);
            Files.writeString(path, body);
            return "wrote " + path.toAbsolutePath();
        }
        return body.length() > 4000 ? body.substring(0, 4000) + "\n…(truncated; use --out)" : body;
    }

    @ShellMethod(key = "coverage", value = "Summarize agent gap / zero-trust coverage for a scan")
    public String coverage(String scanId) {
        return coverageService.coverage(UUID.fromString(scanId)).toString();
    }

    @ShellMethod(key = "discover", value = "Discover repositories under a filesystem path")
    public String discover(@ShellOption String path) {
        var report = discoveryService.discoverFilesystem(Path.of(path));
        return "repositoriesFound=" + report.repositoriesFound()
                + " byLanguage=" + report.byLanguage()
                + " byEcosystem=" + report.byEcosystem()
                + " monorepos=" + report.monorepos();
    }

    @ShellMethod(key = "discover-github", value = "Discover repositories in a GitHub org")
    public String discoverGithub(
            @ShellOption String org,
            @ShellOption(defaultValue = "") String token,
            @ShellOption(defaultValue = "50") int maxRepos
    ) throws Exception {
        String tok = token.isBlank() ? System.getenv().getOrDefault("GITHUB_TOKEN", "") : token;
        var report = gitHubDiscoveryClient.discoverOrg(org, tok, maxRepos);
        return "repositoriesFound=" + report.repositoriesFound()
                + " byLanguage=" + report.byLanguage()
                + " byEcosystem=" + report.byEcosystem();
    }

    @ShellMethod(key = "discover-gitlab", value = "Discover repositories in a GitLab group")
    public String discoverGitlab(
            @ShellOption String group,
            @ShellOption(defaultValue = "") String token,
            @ShellOption(defaultValue = "50") int maxRepos
    ) throws Exception {
        String tok = token.isBlank() ? System.getenv().getOrDefault("GITLAB_TOKEN", "") : token;
        var report = gitLabDiscoveryClient.discoverGroup(group, tok, maxRepos);
        return "repositoriesFound=" + report.repositoriesFound();
    }

    @ShellMethod(key = "discover-bitbucket", value = "Discover repositories in a Bitbucket workspace")
    public String discoverBitbucket(
            @ShellOption String workspace,
            @ShellOption(defaultValue = "") String token,
            @ShellOption(defaultValue = "50") int maxRepos
    ) throws Exception {
        String tok = token.isBlank() ? System.getenv().getOrDefault("BITBUCKET_TOKEN", "") : token;
        var report = bitbucketDiscoveryClient.discoverWorkspace(workspace, tok, maxRepos);
        return "repositoriesFound=" + report.repositoriesFound();
    }

    @ShellMethod(key = "discover-azure", value = "Discover repositories in Azure DevOps org[/project]")
    public String discoverAzure(
            @ShellOption String org,
            @ShellOption(defaultValue = "") String token,
            @ShellOption(defaultValue = "50") int maxRepos
    ) throws Exception {
        String tok = token.isBlank() ? System.getenv().getOrDefault("AZURE_DEVOPS_TOKEN",
                System.getenv().getOrDefault("AZURE_DEVOPS_PAT", "")) : token;
        var report = azureDevOpsDiscoveryClient.discover(org, tok, maxRepos);
        return "repositoriesFound=" + report.repositoriesFound();
    }

    @ShellMethod(key = "scanners", value = "List scanner adapters and availability")
    public String scanners() {
        StringBuilder sb = new StringBuilder();
        scanService.scanners().forEach(s -> sb.append(s.type()).append('\t')
                .append(s.name()).append('\t')
                .append(s.available() ? "available" : "unavailable").append('\t')
                .append(s.builtin() ? "builtin" : "external").append('\n'));
        return sb.toString();
    }

    @ShellMethod(key = "metrics", value = "Show overview metrics")
    public String metrics() {
        return metricsService.overview().toString();
    }

    @ShellMethod(key = "diff", value = "Diff findings between two scans")
    public String diff(String currentScanId, String againstScanId) {
        return scanService.diff(UUID.fromString(currentScanId), UUID.fromString(againstScanId)).toString();
    }
}
