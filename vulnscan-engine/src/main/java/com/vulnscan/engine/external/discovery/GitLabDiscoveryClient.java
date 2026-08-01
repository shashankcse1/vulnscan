package com.vulnscan.engine.discovery;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.RepoProvider;
import com.vulnscan.core.entity.RepositoryEntity;
import com.vulnscan.core.repository.RepositoryRepository;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Component
public class GitLabDiscoveryClient {

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
    private final RepositoryRepository repositoryRepository;

    public GitLabDiscoveryClient(RepositoryRepository repositoryRepository) {
        this.repositoryRepository = repositoryRepository;
    }

    public RepoDiscoveryService.DiscoveryReport discoverGroup(String groupOrUrl, String token, int maxRepos) throws Exception {
        String group = groupOrUrl
                .replace("https://gitlab.com/", "")
                .replace("gitlab.com/", "")
                .replaceAll("/$", "");
        String host = System.getenv().getOrDefault("GITLAB_HOST", "https://gitlab.com");
        List<RepositoryEntity> found = new ArrayList<>();
        Map<String, Integer> byLanguage = new HashMap<>();
        int page = 1;
        int collected = 0;
        while (collected < maxRepos) {
            String encoded = URLEncoder.encode(group, StandardCharsets.UTF_8);
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(host.replaceAll("/$", "") + "/api/v4/groups/" + encoded
                            + "/projects?include_subgroups=true&per_page=50&page=" + page))
                    .timeout(Duration.ofSeconds(20))
                    .header("Accept", "application/json")
                    .header("User-Agent", "vulnscan");
            if (token != null && !token.isBlank()) {
                b.header("PRIVATE-TOKEN", token);
            }
            HttpResponse<String> resp = http.send(b.GET().build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("GitLab API error " + resp.statusCode() + ": " + truncate(resp.body(), 200));
            }
            JsonNode arr = mapper.readTree(resp.body());
            if (!arr.isArray() || arr.isEmpty()) break;
            for (JsonNode repo : arr) {
                if (collected >= maxRepos) break;
                if (repo.path("archived").asBoolean(false) || repo.path("forked_from_project").isObject()) continue;
                RepositoryEntity entity = new RepositoryEntity();
                entity.setId(UUID.randomUUID());
                entity.setName(repo.path("path_with_namespace").asText(repo.path("name").asText()));
                entity.setCloneUrl(repo.path("http_url_to_repo").asText());
                entity.setHtmlUrl(repo.path("web_url").asText());
                entity.setProvider(RepoProvider.GITLAB);
                entity.setDefaultBranch(repo.path("default_branch").asText("main"));
                entity.setLanguages("");
                entity.setEcosystems("");
                entity.setLastDiscoveredAt(Instant.now());
                repositoryRepository.save(entity);
                found.add(entity);
                collected++;
            }
            page++;
        }
        return new RepoDiscoveryService.DiscoveryReport(found.size(), byLanguage, Map.of(), 0, found);
    }

    private String truncate(String s, int n) {
        return s == null ? "" : (s.length() <= n ? s : s.substring(0, n) + "…");
    }
}
