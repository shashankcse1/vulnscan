package com.vulnscan.ide;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

public final class VulnScanClient {
    private static final Gson GSON = new Gson();
    private final String baseUrl;
    private final String apiKey;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public VulnScanClient(String baseUrl, String apiKey) {
        this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.apiKey = apiKey == null ? "" : apiKey;
    }

    public List<String> scan(String type, String target) throws Exception {
        String body = GSON.toJson(Map.of("targetType", type, "target", target, "wait", true));
        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/v1/scans"))
                .timeout(Duration.ofMinutes(10))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json");
        if (!apiKey.isBlank()) b.header("X-API-Key", apiKey);
        HttpResponse<String> resp = http.send(b.POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) {
            throw new IllegalStateException("Scan failed HTTP " + resp.statusCode() + ": " + resp.body());
        }
        JsonObject scan = GSON.fromJson(resp.body(), JsonObject.class);
        String id = scan.get("id").getAsString();
        HttpRequest.Builder fb = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/v1/scans/" + id + "/findings"))
                .timeout(Duration.ofSeconds(60))
                .header("Accept", "application/json");
        if (!apiKey.isBlank()) fb.header("X-API-Key", apiKey);
        HttpResponse<String> findingsResp = http.send(fb.GET().build(), HttpResponse.BodyHandlers.ofString());
        JsonArray arr = GSON.fromJson(findingsResp.body(), JsonArray.class);
        List<String> lines = new ArrayList<>();
        if (arr != null) {
            arr.forEach(el -> {
                JsonObject f = el.getAsJsonObject();
                lines.add(f.get("severity").getAsString() + " — " + f.get("title").getAsString()
                        + (f.has("location") && !f.get("location").isJsonNull()
                        ? " @ " + f.get("location").getAsString() : ""));
            });
        }
        return lines;
    }
}
