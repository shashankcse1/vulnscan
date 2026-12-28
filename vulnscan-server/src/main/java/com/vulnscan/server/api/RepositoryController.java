package com.vulnscan.server.api;

import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.RepositoryRepository;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.discovery.AzureDevOpsDiscoveryClient;
import com.vulnscan.engine.discovery.BitbucketDiscoveryClient;
import com.vulnscan.engine.discovery.GitHubDiscoveryClient;
import com.vulnscan.engine.discovery.GitLabDiscoveryClient;
import com.vulnscan.engine.discovery.RepoDiscoveryService;
import com.vulnscan.engine.security.TargetValidator;
import com.vulnscan.engine.service.ScanService;
import com.vulnscan.server.security.AuthContext;
import com.vulnscan.core.domain.Role;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/repositories")
public class RepositoryController {

    private final RepositoryRepository repositoryRepository;
    private final RepoDiscoveryService discoveryService;
    private final GitHubDiscoveryClient gitHubDiscoveryClient;
    private final GitLabDiscoveryClient gitLabDiscoveryClient;
    private final BitbucketDiscoveryClient bitbucketDiscoveryClient;
    private final AzureDevOpsDiscoveryClient azureDevOpsDiscoveryClient;
    private final TargetValidator targetValidator;
    private final AuditService auditService;
    private final ScanService scanService;

    public RepositoryController(RepositoryRepository repositoryRepository,
                                RepoDiscoveryService discoveryService,
                                GitHubDiscoveryClient gitHubDiscoveryClient,
                                GitLabDiscoveryClient gitLabDiscoveryClient,
                                BitbucketDiscoveryClient bitbucketDiscoveryClient,
                                AzureDevOpsDiscoveryClient azureDevOpsDiscoveryClient,
                                TargetValidator targetValidator,
                                AuditService auditService,
                                ScanService scanService) {
        this.repositoryRepository = repositoryRepository;
        this.discoveryService = discoveryService;
        this.gitHubDiscoveryClient = gitHubDiscoveryClient;
        this.gitLabDiscoveryClient = gitLabDiscoveryClient;
        this.bitbucketDiscoveryClient = bitbucketDiscoveryClient;
        this.azureDevOpsDiscoveryClient = azureDevOpsDiscoveryClient;
        this.targetValidator = targetValidator;
        this.auditService = auditService;
        this.scanService = scanService;
    }

    @GetMapping
    public List<RepositoryEntity> list(@RequestParam(required = false) String language,
                                       @RequestParam(required = false) String ecosystem) {
        AuthContext.requireAtLeast(Role.VIEWER);
        if (language != null && !language.isBlank()) {
            return repositoryRepository.findByLanguagesContainingIgnoreCase(language);
        }
        if (ecosystem != null && !ecosystem.isBlank()) {
            return repositoryRepository.findByEcosystemsContainingIgnoreCase(ecosystem);
        }
        return repositoryRepository.findAll();
    }

    @PostMapping("/discover")
    public Map<String, Object> discover(@RequestBody Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        String path = String.valueOf(body.getOrDefault("target", "."));
        targetValidator.validate(ScanTargetType.REPOSITORY, new ScanRequest(UUID.randomUUID(), path, Map.of()));
        RepoDiscoveryService.DiscoveryReport report = discoveryService.discoverFilesystem(Path.of(path));
        auditService.record("REPO_DISCOVER", AuthContext.subject(), "Repository", path,
                "found=" + report.repositoriesFound());
        Map<String, Object> result = reportMap("LOCAL", path, report);
        maybeAutoScan(body, report);
        return result;
    }

    @PostMapping("/discover/github")
    public Map<String, Object> discoverGitHub(@RequestBody Map<String, Object> body) throws Exception {
        AuthContext.requireAtLeast(Role.ANALYST);
        String org = String.valueOf(body.getOrDefault("org", body.getOrDefault("target", "")));
        if (org.isBlank() || "null".equals(org)) {
            throw new IllegalArgumentException("org is required (e.g. my-org or github.com/my-org)");
        }
        String token = body.containsKey("token")
                ? String.valueOf(body.get("token"))
                : System.getenv().getOrDefault("GITHUB_TOKEN", "");
        int max = maxRepos(body);
        RepoDiscoveryService.DiscoveryReport report = gitHubDiscoveryClient.discoverOrg(org, token, max);
        auditService.record("REPO_DISCOVER_GITHUB", AuthContext.subject(), "Repository", org,
                "found=" + report.repositoriesFound());
        return reportMap("GITHUB", org, report);
    }

    @PostMapping("/discover/gitlab")
    public Map<String, Object> discoverGitLab(@RequestBody Map<String, Object> body) throws Exception {
        AuthContext.requireAtLeast(Role.ANALYST);
        String group = String.valueOf(body.getOrDefault("group", body.getOrDefault("target", "")));
        if (group.isBlank() || "null".equals(group)) {
            throw new IllegalArgumentException("group is required");
        }
        String token = body.containsKey("token")
                ? String.valueOf(body.get("token"))
                : System.getenv().getOrDefault("GITLAB_TOKEN", "");
        RepoDiscoveryService.DiscoveryReport report = gitLabDiscoveryClient.discoverGroup(group, token, maxRepos(body));
        auditService.record("REPO_DISCOVER_GITLAB", AuthContext.subject(), "Repository", group,
                "found=" + report.repositoriesFound());
        return reportMap("GITLAB", group, report);
    }

    @PostMapping("/discover/bitbucket")
    public Map<String, Object> discoverBitbucket(@RequestBody Map<String, Object> body) throws Exception {
        AuthContext.requireAtLeast(Role.ANALYST);
        String workspace = String.valueOf(body.getOrDefault("workspace", body.getOrDefault("target", "")));
        if (workspace.isBlank() || "null".equals(workspace)) {
            throw new IllegalArgumentException("workspace is required");
        }
        String token = body.containsKey("token")
                ? String.valueOf(body.get("token"))
                : System.getenv().getOrDefault("BITBUCKET_TOKEN", "");
        RepoDiscoveryService.DiscoveryReport report =
                bitbucketDiscoveryClient.discoverWorkspace(workspace, token, maxRepos(body));
        auditService.record("REPO_DISCOVER_BITBUCKET", AuthContext.subject(), "Repository", workspace,
                "found=" + report.repositoriesFound());
        return reportMap("BITBUCKET", workspace, report);
    }

    @PostMapping("/discover/azure-devops")
    public Map<String, Object> discoverAzure(@RequestBody Map<String, Object> body) throws Exception {
        AuthContext.requireAtLeast(Role.ANALYST);
        String org = String.valueOf(body.getOrDefault("org", body.getOrDefault("target", "")));
        if (org.isBlank() || "null".equals(org)) {
            throw new IllegalArgumentException("org or org/project is required");
        }
        String token = body.containsKey("token")
                ? String.valueOf(body.get("token"))
                : System.getenv().getOrDefault("AZURE_DEVOPS_TOKEN",
                System.getenv().getOrDefault("AZURE_DEVOPS_PAT", ""));
        RepoDiscoveryService.DiscoveryReport report =
                azureDevOpsDiscoveryClient.discover(org, token, maxRepos(body));
        auditService.record("REPO_DISCOVER_AZURE", AuthContext.subject(), "Repository", org,
                "found=" + report.repositoriesFound());
        return reportMap("AZURE_DEVOPS", org, report);
    }

    @PostMapping("/{id}/owners")
    public RepositoryEntity setOwners(@PathVariable UUID id, @RequestBody Map<String, String> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        RepositoryEntity repo = repositoryRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Repository not found"));
        repo.setOwners(body.getOrDefault("owners", ""));
        repositoryRepository.save(repo);
        auditService.record("REPO_OWNERS_SET", AuthContext.subject(), "Repository", id.toString(), repo.getOwners());
        return repo;
    }

    @PostMapping("/{id}/scan")
    public Map<String, Object> scanRepo(@PathVariable UUID id, @RequestBody(required = false) Map<String, Object> body) {
        AuthContext.requireAtLeast(Role.ANALYST);
        RepositoryEntity repo = repositoryRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Repository not found"));
        if (repo.getLocalPath() == null || repo.getLocalPath().isBlank()) {
            throw new IllegalArgumentException("Repository has no localPath; clone first or discover from filesystem");
        }
        boolean code = body == null || !body.containsKey("code") || Boolean.parseBoolean(String.valueOf(body.get("code")));
        boolean secrets = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("secrets", "true")));
        List<String> scanIds = new ArrayList<>();
        UUID tenantId = AuthContext.tenantId();
        if (code) {
            ScanJobEntity job = scanService.createScan(ScanTargetType.CODE, repo.getLocalPath(), Map.of(), tenantId);
            scanService.executeAsync(job.getId());
            scanIds.add(job.getId().toString());
        }
        if (secrets) {
            ScanJobEntity job = scanService.createScan(ScanTargetType.SECRETS, repo.getLocalPath(), Map.of(), tenantId);
            scanService.executeAsync(job.getId());
            scanIds.add(job.getId().toString());
        }
        repo.setLastScannedAt(Instant.now());
        repositoryRepository.save(repo);
        return Map.of("repositoryId", id.toString(), "scanIds", scanIds);
    }

    private void maybeAutoScan(Map<String, Object> body, RepoDiscoveryService.DiscoveryReport report) {
        boolean autoCode = Boolean.parseBoolean(String.valueOf(body.getOrDefault("autoScanCode", "false")));
        boolean autoSecrets = Boolean.parseBoolean(String.valueOf(body.getOrDefault("autoScanSecrets", "false")));
        if (!autoCode && !autoSecrets) return;
        UUID tenantId = AuthContext.tenantId();
        for (RepositoryEntity repo : report.repositories()) {
            if (repo.getLocalPath() == null) continue;
            if (autoCode) {
                ScanJobEntity job = scanService.createScan(ScanTargetType.CODE, repo.getLocalPath(), Map.of(), tenantId);
                scanService.executeAsync(job.getId());
            }
            if (autoSecrets) {
                ScanJobEntity job = scanService.createScan(ScanTargetType.SECRETS, repo.getLocalPath(), Map.of(), tenantId);
                scanService.executeAsync(job.getId());
            }
        }
    }

    private int maxRepos(Map<String, Object> body) {
        return body.containsKey("maxRepos")
                ? Integer.parseInt(String.valueOf(body.get("maxRepos")))
                : 50;
    }

    private Map<String, Object> reportMap(String provider, String target, RepoDiscoveryService.DiscoveryReport report) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("provider", provider);
        m.put("target", target);
        m.put("repositoriesFound", report.repositoriesFound());
        m.put("byLanguage", report.byLanguage());
        m.put("byEcosystem", report.byEcosystem());
        m.put("monorepos", report.monorepos());
        return m;
    }
}
