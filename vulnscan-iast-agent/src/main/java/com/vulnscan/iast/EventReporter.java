package com.vulnscan.iast;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;

public class EventReporter {
    private final AgentConfig cfg;
    private final ConcurrentLinkedQueue<String> queue = new ConcurrentLinkedQueue<>();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    public EventReporter(AgentConfig cfg) {
        this.cfg = cfg;
    }

    public AgentConfig config() {
        return cfg;
    }

    public void report(String eventType, String severity, String title, String location, String evidence) {
        String json = "{"
                + "\"agentId\":\"" + esc(cfg.agentId()) + "\","
                + "\"appName\":\"" + esc(cfg.appName()) + "\","
                + "\"eventType\":\"" + esc(eventType) + "\","
                + "\"severity\":\"" + esc(severity) + "\","
                + "\"title\":\"" + esc(title) + "\","
                + "\"location\":\"" + esc(location) + "\","
                + "\"evidence\":\"" + esc(evidence) + "\","
                + "\"language\":\"java\","
                + "\"raspBlock\":" + cfg.raspBlock()
                + "}";
        queue.add(json);
        if (queue.size() >= 5) flush();
    }

    public synchronized void flush() {
        List<String> batch = new ArrayList<>();
        String item;
        while ((item = queue.poll()) != null && batch.size() < 50) batch.add(item);
        if (batch.isEmpty()) return;
        String body = "[" + String.join(",", batch) + "]";
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder()
                    .uri(URI.create(cfg.apiUrl().replaceAll("/$", "") + "/api/v1/iast/events"))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
            if (cfg.apiKey() != null && !cfg.apiKey().isBlank()) {
                b.header("X-API-Key", cfg.apiKey());
            }
            http.send(b.build(), HttpResponse.BodyHandlers.discarding());
        } catch (Exception ignored) {
            // RASP must not crash the host app on report failure
        }
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ");
    }
}
