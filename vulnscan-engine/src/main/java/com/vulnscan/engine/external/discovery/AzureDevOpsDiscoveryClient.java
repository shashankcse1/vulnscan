package com.vulnscan.engine.discovery;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.RepoProvider;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.RepositoryRepository;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class AzureDevOpsDiscoveryClient {

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
    private final RepositoryRepository repositoryRepository;

    public AzureDevOpsDiscoveryClient(RepositoryRepository repositoryRepository) {
        this.repositoryRepository = repositoryRepository;
    }

    /**
     * @param orgProject {@code org} or {@code org/project}
     */
    public RepoDiscoveryService.DiscoveryReport discover(String orgProject, String token, int maxRepos) throws Exception {
        String raw = orgProject.replace("https://dev.azure.com/", "").replaceAll("/$", "");
        String[] parts = raw.split("/");
        if (parts.length < 1 || parts[0].isBlank()) {
            throw new IllegalArgumentException("org or org/project is required");
        }
        String org = parts[0];
        String project = parts.length >= 2 ? parts[1] : null;
        String api = project == null
                ? "https://dev.azure.com/" + org + "/_apis/git/repositories?api-version=7.1"
                : "https://dev.azure.com/" + org + "/" + project + "/_apis/git/repositories?api-version=7.1";

        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(api))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/json")
                .header("User-Agent", "vulnscan");
        if (token != null && !token.isBlank()) {
            String basic = Base64.getEncoder().encodeToString((":" + token).getBytes(StandardCharsets.UTF_8));
            b.header("Authorization", "Basic " + basic);
        }
        HttpResponse<String> resp = http.send(b.GET().build(), HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("Azure DevOps API error " + resp.statusCode() + ": " + truncate(resp.body(), 200));
        }
        JsonNode values = mapper.readTree(resp.body()).path("value");
        List<RepositoryEntity> found = new ArrayList<>();
        Map<String, Integer> byLanguage = new HashMap<>();
        int collected = 0;
        if (values.isArray()) {
            for (JsonNode repo : values) {
                if (collected >= maxRepos) break;
                if (repo.path("isDisabled").asBoolean(false)) continue;
                RepositoryEntity entity = new RepositoryEntity();
                entity.setId(UUID.randomUUID());
                entity.setName(org + "/" + repo.path("name").asText());
                entity.setCloneUrl(repo.path("remoteUrl").asText());
                entity.setHtmlUrl(repo.path("webUrl").asText());
                entity.setProvider(RepoProvider.AZURE_DEVOPS);
                entity.setDefaultBranch(repo.path("defaultBranch").asText("refs/heads/main")
                        .replace("refs/heads/", ""));
                entity.setLanguages("");
                entity.setEcosystems("");
                entity.setLastDiscoveredAt(Instant.now());
                repositoryRepository.save(entity);
                found.add(entity);
                collected++;
            }
        }
        return new RepoDiscoveryService.DiscoveryReport(found.size(), byLanguage, Map.of(), 0, found);
    }

    private String truncate(String s, int n) {
        return s == null ? "" : (s.length() <= n ? s : s.substring(0, n) + "…");
    }
}
