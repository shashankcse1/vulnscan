package com.vulnscan.engine.edr;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/**
 * CrowdStrike API client: OAuth token cache, GET/POST, cursor pagination.
 */
@Component
public class CrowdStrikeApiClient {

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    private volatile String cachedToken;
    private volatile Instant tokenExpiresAt = Instant.EPOCH;
    private volatile String cachedBase = "";

    public record Config(String baseUrl, String clientId, String clientSecret) {
        public boolean configured() {
            return clientId != null && !clientId.isBlank()
                    && clientSecret != null && !clientSecret.isBlank();
        }
    }

    public Config configFromEnv() {
        String base = env("CROWDSTRIKE_BASE_URL");
        if (base == null || base.isBlank()) base = "https://api.crowdstrike.com";
        return new Config(base.replaceAll("/$", ""),
                env("CROWDSTRIKE_CLIENT_ID"),
                env("CROWDSTRIKE_CLIENT_SECRET"));
    }

    public boolean configured() {
        return configFromEnv().configured();
    }

    public synchronized String token(Config cfg) throws Exception {
        if (cfg.baseUrl().equals(cachedBase) && cachedToken != null
                && Instant.now().isBefore(tokenExpiresAt.minusSeconds(60))) {
            return cachedToken;
        }
        String basic = Base64.getEncoder().encodeToString(
                (cfg.clientId() + ":" + cfg.clientSecret()).getBytes(StandardCharsets.UTF_8));
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(cfg.baseUrl() + "/oauth2/token"))
                .timeout(Duration.ofSeconds(30))
                .header("Authorization", "Basic " + basic)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "client_id=" + enc(cfg.clientId())
                                + "&client_secret=" + enc(cfg.clientSecret())))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("CrowdStrike OAuth failed HTTP " + resp.statusCode());
        }
        JsonNode body = mapper.readTree(resp.body());
        cachedToken = body.path("access_token").asText("");
        int expiresIn = body.path("expires_in").asInt(1700);
        tokenExpiresAt = Instant.now().plusSeconds(Math.max(60, expiresIn));
        cachedBase = cfg.baseUrl();
        if (cachedToken.isBlank()) throw new IllegalStateException("CrowdStrike OAuth returned empty token");
        return cachedToken;
    }

    public JsonNode get(Config cfg, String pathAndQuery) throws Exception {
        String token = token(cfg);
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(cfg.baseUrl() + pathAndQuery))
                .timeout(Duration.ofSeconds(45))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) return null;
        if (resp.body() == null || resp.body().isBlank()) return null;
        return mapper.readTree(resp.body());
    }

    public JsonNode post(Config cfg, String path, String jsonBody) throws Exception {
        String token = token(cfg);
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(cfg.baseUrl() + path))
                .timeout(Duration.ofSeconds(45))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody == null ? "{}" : jsonBody))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) return null;
        if (resp.body() == null || resp.body().isBlank()) return null;
        return mapper.readTree(resp.body());
    }

    public HttpResponse<String> postRaw(Config cfg, String path, String jsonBody) throws Exception {
        String token = token(cfg);
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(cfg.baseUrl() + path))
                .timeout(Duration.ofSeconds(45))
                .header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody == null ? "{}" : jsonBody))
                .build();
        return http.send(req, HttpResponse.BodyHandlers.ofString());
    }

    /**
     * Paginate CrowdStrike query endpoints that return {@code resources[]} of IDs and
     * optional {@code meta.pagination.after} / offset.
     */
    public List<String> queryAllIds(Config cfg, String queryPath, int pageLimit, int maxIds) throws Exception {
        List<String> ids = new ArrayList<>();
        String after = null;
        int offset = 0;
        while (ids.size() < maxIds) {
            String path = queryPath;
            String sep = path.contains("?") ? "&" : "?";
            path = path + sep + "limit=" + pageLimit;
            if (after != null && !after.isBlank()) {
                path = path + "&after=" + enc(after);
            } else if (offset > 0) {
                path = path + "&offset=" + offset;
            }
            JsonNode q = get(cfg, path);
            if (q == null) break;
            JsonNode resources = q.path("resources");
            if (!resources.isArray() || resources.isEmpty()) break;
            int before = ids.size();
            for (JsonNode id : resources) {
                ids.add(id.asText());
                if (ids.size() >= maxIds) break;
            }
            JsonNode pag = q.path("meta").path("pagination");
            after = pag.path("after").asText(null);
            int total = pag.path("total").asInt(-1);
            offset += resources.size();
            if (ids.size() == before) break;
            if (after == null || after.isBlank()) {
                if (total > 0 && ids.size() >= total) break;
                if (resources.size() < pageLimit) break;
                if (!pag.has("offset") && !pag.has("total")) break;
            }
        }
        return ids;
    }

    /** Fetch entity details in batches of {@code batchSize}. */
    public List<JsonNode> entitiesByIds(Config cfg, String entitiesPath, List<String> ids,
                                        int batchSize) throws Exception {
        List<JsonNode> out = new ArrayList<>();
        if (ids == null || ids.isEmpty()) return out;
        for (int i = 0; i < ids.size(); i += batchSize) {
            List<String> batch = ids.subList(i, Math.min(i + batchSize, ids.size()));
            String body = mapper.writeValueAsString(Map.of("ids", batch));
            JsonNode details = post(cfg, entitiesPath, body);
            if (details == null) continue;
            for (JsonNode r : details.path("resources")) out.add(r);
        }
        return out;
    }

    public <T> List<T> mapEntities(Config cfg, String queryPath, String entitiesPath,
                                   int pageLimit, int maxIds, int batchSize,
                                   Function<JsonNode, T> mapperFn) throws Exception {
        List<String> ids = queryAllIds(cfg, queryPath, pageLimit, maxIds);
        List<JsonNode> entities = entitiesByIds(cfg, entitiesPath, ids, batchSize);
        List<T> out = new ArrayList<>();
        for (JsonNode n : entities) {
            T t = mapperFn.apply(n);
            if (t != null) out.add(t);
        }
        return out;
    }

    public Map<String, Object> status() {
        Config cfg = configFromEnv();
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("configured", cfg.configured());
        m.put("baseUrl", cfg.baseUrl());
        m.put("tokenCached", cachedToken != null && Instant.now().isBefore(tokenExpiresAt));
        return m;
    }

    private static String env(String k) {
        String v = System.getenv(k);
        return v == null ? "" : v.trim();
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
