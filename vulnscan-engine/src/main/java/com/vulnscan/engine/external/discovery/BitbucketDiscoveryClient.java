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
public class BitbucketDiscoveryClient {

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
    private final RepositoryRepository repositoryRepository;

    public BitbucketDiscoveryClient(RepositoryRepository repositoryRepository) {
        this.repositoryRepository = repositoryRepository;
    }

    public RepoDiscoveryService.DiscoveryReport discoverWorkspace(String workspace, String token, int maxRepos) throws Exception {
        String ws = workspace.replace("https://bitbucket.org/", "").replace("bitbucket.org/", "").replaceAll("/$", "");
        List<RepositoryEntity> found = new ArrayList<>();
        Map<String, Integer> byLanguage = new HashMap<>();
        String url = "https://api.bitbucket.org/2.0/repositories/" + ws + "?pagelen=50";
        int collected = 0;
        while (url != null && collected < maxRepos) {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(20))
                    .header("Accept", "application/json")
                    .header("User-Agent", "vulnscan");
            if (token != null && !token.isBlank()) {
                // token may be "user:app_password" or bare Bearer
                if (token.contains(":")) {
                    String basic = Base64.getEncoder().encodeToString(token.getBytes(StandardCharsets.UTF_8));
                    b.header("Authorization", "Basic " + basic);
                } else {
                    b.header("Authorization", "Bearer " + token);
                }
            }
            HttpResponse<String> resp = http.send(b.GET().build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                throw new IllegalStateException("Bitbucket API error " + resp.statusCode() + ": " + truncate(resp.body(), 200));
            }
            JsonNode root = mapper.readTree(resp.body());
            JsonNode values = root.path("values");
            if (!values.isArray() || values.isEmpty()) break;
            for (JsonNode repo : values) {
                if (collected >= maxRepos) break;
                RepositoryEntity entity = new RepositoryEntity();
                entity.setId(UUID.randomUUID());
                entity.setName(repo.path("full_name").asText(repo.path("name").asText()));
                entity.setCloneUrl(repo.path("links").path("clone").isArray() && repo.path("links").path("clone").size() > 0
                        ? repo.path("links").path("clone").get(0).path("href").asText()
                        : "");
                entity.setHtmlUrl(repo.path("links").path("html").path("href").asText());
                entity.setProvider(RepoProvider.BITBUCKET);
                entity.setDefaultBranch(repo.path("mainbranch").path("name").asText("main"));
                String lang = repo.path("language").asText("");
                entity.setLanguages(lang);
                entity.setEcosystems("");
                entity.setLastDiscoveredAt(Instant.now());
                repositoryRepository.save(entity);
                found.add(entity);
                if (!lang.isBlank()) byLanguage.merge(lang.toUpperCase(), 1, Integer::sum);
                collected++;
            }
            url = root.path("next").asText(null);
            if (url != null && url.isBlank()) url = null;
        }
        return new RepoDiscoveryService.DiscoveryReport(found.size(), byLanguage, Map.of(), 0, found);
    }

    private String truncate(String s, int n) {
        return s == null ? "" : (s.length() <= n ? s : s.substring(0, n) + "…");
    }
}
