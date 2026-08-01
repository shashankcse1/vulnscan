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
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class GitHubDiscoveryClient {

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
    private final RepositoryRepository repositoryRepository;

    public GitHubDiscoveryClient(RepositoryRepository repositoryRepository) {
        this.repositoryRepository = repositoryRepository;
    }

    public RepoDiscoveryService.DiscoveryReport discoverOrg(String orgOrUrl, String token, int maxRepos) throws Exception {
        String org = orgOrUrl.replace("https://github.com/", "").replace("github.com/", "").replaceAll("/$", "");
        List<RepositoryEntity> found = new ArrayList<>();
        Map<String, Integer> byLanguage = new HashMap<>();
        Map<String, Integer> byEcosystem = new HashMap<>();

        int page = 1;
        int collected = 0;
        while (collected < maxRepos) {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create("https://api.github.com/orgs/" + org + "/repos?per_page=50&page=" + page))
                    .timeout(Duration.ofSeconds(20))
                    .header("Accept", "application/vnd.github+json")
                    .header("User-Agent", "vulnscan");
            if (token != null && !token.isBlank()) {
                b.header("Authorization", "Bearer " + token);
            }
            HttpResponse<String> resp = http.send(b.GET().build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("GitHub API error " + resp.statusCode() + ": " + truncate(resp.body(), 200));
            }
            JsonNode arr = mapper.readTree(resp.body());
            if (!arr.isArray() || arr.isEmpty()) break;
            for (JsonNode repo : arr) {
                if (collected >= maxRepos) break;
                if (repo.path("archived").asBoolean(false) || repo.path("fork").asBoolean(false)) continue;
                RepositoryEntity entity = new RepositoryEntity();
                entity.setId(UUID.randomUUID());
                entity.setName(repo.path("full_name").asText());
                entity.setCloneUrl(repo.path("clone_url").asText());
                entity.setHtmlUrl(repo.path("html_url").asText());
                entity.setProvider(RepoProvider.GITHUB);
                entity.setDefaultBranch(repo.path("default_branch").asText("main"));
                String lang = repo.path("language").asText("");
                entity.setLanguages(lang);
                entity.setEcosystems("");
                entity.setLastDiscoveredAt(Instant.now());
                repositoryRepository.save(entity);
                found.add(entity);
                if (!lang.isBlank()) byLanguage.merge(lang.toUpperCase(), 1, Integer::sum);
                collected++;
            }
            page++;
        }
        return new RepoDiscoveryService.DiscoveryReport(found.size(), byLanguage, byEcosystem, 0, found);
    }

    private String truncate(String s, int n) {
        return s == null ? "" : (s.length() <= n ? s : s.substring(0, n) + "…");
    }
}
