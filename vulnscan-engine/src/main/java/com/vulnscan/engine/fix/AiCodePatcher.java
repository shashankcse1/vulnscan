package com.vulnscan.engine.fix;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.entity.FindingEntity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Semantic / AI-assisted source patches for SAST findings.
 * Uses OpenAI-compatible API when {@code VULNSCAN_AI_API_KEY} is set; otherwise applies
 * deterministic secure-coding rewrites for common patterns (no invented CVEs).
 */
@Component
public class AiCodePatcher {

    private static final Logger log = LoggerFactory.getLogger(AiCodePatcher.class);
    private static final Pattern FENCE = Pattern.compile("```(?:\\w+)?\\n([\\s\\S]*?)```");

    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15)).build();

    public List<ManifestPatcher.Patch> buildPatches(List<FindingEntity> findings,
                                                    Map<String, String> sourceFiles) {
        List<ManifestPatcher.Patch> patches = new ArrayList<>();
        Map<String, String> working = new HashMap<>(sourceFiles);
        for (FindingEntity f : findings) {
            if (f.getCategory() != FindingCategory.SAST && f.getCategory() != FindingCategory.SECRET) continue;
            if (f.getLocation() == null || !f.getLocation().contains(":")) continue;
            String path = f.getLocation().substring(0, f.getLocation().lastIndexOf(':'));
            // normalize leading paths
            path = path.replace('\\', '/');
            if (path.startsWith("./")) path = path.substring(2);
            String content = working.get(path);
            if (content == null) continue;
            String next = heuristicPatch(content, f);
            if (next == null) {
                next = llmPatch(content, f);
            }
            if (next != null && !next.equals(content)) {
                working.put(path, next);
                patches.add(new ManifestPatcher.Patch(path, next, f.getTitle(), null, "secure-rewrite"));
            }
        }
        return patches;
    }

    private String heuristicPatch(String content, FindingEntity f) {
        String title = (f.getTitle() == null ? "" : f.getTitle()).toLowerCase();
        String rem = (f.getRemediation() == null ? "" : f.getRemediation()).toLowerCase();
        String sub = (f.getSubCategory() == null ? "" : f.getSubCategory()).toLowerCase();
        String combined = title + " " + rem + " " + sub;

        if (combined.contains("md5") || combined.contains("sha1")) {
            return content.replace("MessageDigest.getInstance(\"MD5\")", "MessageDigest.getInstance(\"SHA-256\")")
                    .replace("MessageDigest.getInstance(\"SHA-1\")", "MessageDigest.getInstance(\"SHA-256\")")
                    .replace("MessageDigest.getInstance(\"SHA1\")", "MessageDigest.getInstance(\"SHA-256\")")
                    .replace("hashlib.md5", "hashlib.sha256")
                    .replace("hashlib.sha1", "hashlib.sha256");
        }
        if (combined.contains("sql injection") || combined.contains("sqli") || combined.contains("string concat")) {
            // conservative: comment marker only when we can't safely rewrite
            if (content.contains("Statement") && content.contains("executeQuery(\"") && content.contains("+")) {
                return content.replace("executeQuery(\"", "executeQuery(/* vulnscan: use PreparedStatement */ \"");
            }
        }
        if (combined.contains("hardcoded") || combined.contains("secret") || f.getCategory() == FindingCategory.SECRET) {
            String next = content.replaceAll(
                    "(?i)(password|secret|api[_-]?key|token)\\s*=\\s*\"[^\"]+\"",
                    "$1 = System.getenv(\"SECRET_VALUE\")");
            next = next.replaceAll(
                    "(?i)(password|secret|api[_-]?key|token)\\s*=\\s*'[^']+'",
                    "$1 = os.environ['SECRET_VALUE']");
            return next.equals(content) ? null : next;
        }
        if (combined.contains("eval(") || combined.contains("exec(")) {
            return content.replace("eval(", "/* vulnscan: remove eval */ void(")
                    .replace("Runtime.getRuntime().exec(",
                            "/* vulnscan: avoid Runtime.exec */ null; // was Runtime.getRuntime().exec(");
        }
        return null;
    }

    private String llmPatch(String content, FindingEntity f) {
        String apiKey = System.getenv().getOrDefault("VULNSCAN_AI_API_KEY", "");
        if (apiKey.isBlank()) return null;
        String base = System.getenv().getOrDefault("VULNSCAN_AI_BASE_URL", "https://api.openai.com/v1");
        String model = System.getenv().getOrDefault("VULNSCAN_AI_MODEL", "gpt-4o-mini");
        try {
            String prompt = "You are a secure-coding assistant. Return ONLY the full patched file contents "
                    + "in a single markdown code fence. Fix this finding without inventing CVEs.\n"
                    + "Finding: " + f.getTitle() + "\n"
                    + "Description: " + f.getDescription() + "\n"
                    + "Remediation: " + f.getRemediation() + "\n"
                    + "Location: " + f.getLocation() + "\n\n"
                    + "Source:\n```\n" + truncate(content, 12000) + "\n```";
            Map<String, Object> body = Map.of(
                    "model", model,
                    "messages", List.of(
                            Map.of("role", "system", "content", "Return only patched source in one code fence."),
                            Map.of("role", "user", "content", prompt)
                    ),
                    "temperature", 0.1
            );
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(base.replaceAll("/$", "") + "/chat/completions"))
                    .timeout(Duration.ofSeconds(90))
                    .header("Authorization", "Bearer " + apiKey)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(body)))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 400) {
                log.debug("AI patch HTTP {}: {}", resp.statusCode(), resp.body());
                return null;
            }
            JsonNode root = mapper.readTree(resp.body());
            String text = root.path("choices").path(0).path("message").path("content").asText("");
            Matcher m = FENCE.matcher(text);
            if (m.find()) return m.group(1);
            return text.isBlank() ? null : text;
        } catch (Exception e) {
            log.debug("AI patch failed: {}", e.getMessage());
            return null;
        }
    }

    /** Fetch source file content from GitHub for AI/heuristic patching. */
    public Map<String, String> loadSourcesFromGithub(String ownerRepo, String ref, String token,
                                                    List<FindingEntity> findings) {
        Map<String, String> files = new HashMap<>();
        for (FindingEntity f : findings) {
            if (f.getLocation() == null || !f.getLocation().contains(":")) continue;
            String path = f.getLocation().substring(0, f.getLocation().lastIndexOf(':')).replace('\\', '/');
            if (path.startsWith("./")) path = path.substring(2);
            if (files.containsKey(path)) continue;
            try {
                String content = getGithubFile(ownerRepo, path, ref, token);
                if (content != null) files.put(path, content);
            } catch (Exception ignored) {
            }
        }
        return files;
    }

    private String getGithubFile(String repo, String path, String ref, String token) throws Exception {
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create("https://api.github.com/repos/" + repo + "/contents/" + path + "?ref=" + ref))
                .timeout(Duration.ofSeconds(20))
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", "Bearer " + token)
                .header("User-Agent", "vulnscan")
                .GET().build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() >= 400) return null;
        JsonNode n = mapper.readTree(resp.body());
        if (!"base64".equals(n.path("encoding").asText())) return null;
        String raw = n.path("content").asText("").replace("\n", "");
        return new String(Base64.getDecoder().decode(raw), StandardCharsets.UTF_8);
    }

    private String truncate(String s, int n) {
        return s.length() <= n ? s : s.substring(0, n);
    }
}
