package com.vulnscan.engine.ci;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Wave 303/304 — multi-scanner SARIF merge board with EU article tags.
 * DefectDojo-style fingerprint merge lite — not full engagement SaaS.
 */
@Service
public class SarifMergeBoardService {

    public static final String CUE =
            "SARIF merge board lite — multi-scanner fingerprint merge + EU article tags; not DefectDojo SaaS";

    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final ConcurrentHashMap<String, BoardState> boards = new ConcurrentHashMap<>();

    public SarifMergeBoardService(AuditService auditService) {
        this.auditService = auditService;
    }

    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        BoardState board = boardFor(tenantId);
        if (forceSeed || board.items.isEmpty()) {
            ingestSarif(board, "trivy", sampleSarif("trivy", "CVE-2024-0001", "pkg/openssl", 1, "error"));
            ingestSarif(board, "grype", sampleSarif("grype", "CVE-2024-0001", "pkg/openssl", 1, "error"));
            ingestSarif(board, "semgrep", sampleSarif("semgrep", "secrets.aws-key", "src/config.py", 12, "warning"));
            ingestSarif(board, "kics", sampleSarif("kics", "CKV_AWS_20", "infra/s3.tf", 4, "error"));
        }
        auditService.record("SARIF_MERGE_SYNC", actor, "SarifMergeBoard", null,
                "items=" + board.items.size(), tenantId);
        return summary(tenantId);
    }

    public Map<String, Object> ingest(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        BoardState board = boardFor(tenantId);
        int ingested = 0;
        if (body != null && body.get("runs") instanceof List<?> runs) {
            for (Object o : runs) {
                if (!(o instanceof Map<?, ?> run)) continue;
                Object toolObj = run.get("tool");
                String tool = toolObj == null ? "unknown" : String.valueOf(toolObj);
                Object sarif = run.get("sarif");
                if (sarif == null) continue;
                if (!dryRun) {
                    ingestSarif(board, tool, sarif);
                }
                ingested++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("ingestedRuns", ingested);
        out.put("itemCount", board.items.size());
        out.put("wave", 303);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> board(UUID tenantId) {
        BoardState board = boardFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", board.items.size());
        out.put("items", new ArrayList<>(board.items.values()));
        out.put("tools", new ArrayList<>(board.tools));
        out.put("wave", 303);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> summary(UUID tenantId) {
        BoardState board = boardFor(tenantId);
        int multi = 0;
        for (Map<String, Object> item : board.items.values()) {
            @SuppressWarnings("unchecked")
            List<String> sources = (List<String>) item.getOrDefault("sources", List.of());
            if (sources.size() > 1) multi++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("itemCount", board.items.size());
        out.put("toolCount", board.tools.size());
        out.put("multiSourceCount", multi);
        out.put("tools", new ArrayList<>(board.tools));
        out.put("wave", 303);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> merge(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        BoardState board = boardFor(tenantId);
        int merged = 0;
        for (Map<String, Object> item : board.items.values()) {
            @SuppressWarnings("unchecked")
            List<String> sources = (List<String>) item.getOrDefault("sources", List.of());
            if (sources.size() > 1) {
                merged++;
                if (!dryRun) item.put("status", "MERGED");
            }
        }
        if (!dryRun) {
            auditService.record("SARIF_MERGE", actor, "SarifMergeBoard", null,
                    "merged=" + merged, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mergedCount", merged);
        out.put("itemCount", board.items.size());
        out.put("wave", 303);
        out.put("cue", CUE);
        return out;
    }

    public Map<String, Object> tagArticles(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        BoardState board = boardFor(tenantId);
        int tagged = 0;
        for (Map<String, Object> item : board.items.values()) {
            List<String> tags = articleTagsFor(item);
            if (tags.isEmpty()) continue;
            tagged++;
            if (!dryRun) item.put("articleTags", tags);
        }
        if (!dryRun) {
            auditService.record("SARIF_EU_TAGS", actor, "SarifMergeBoard", null,
                    "tagged=" + tagged, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("taggedCount", tagged);
        out.put("itemCount", board.items.size());
        out.put("wave", 304);
        out.put("cue", "EU article tags on merge board — CRA/NIS2/DORA cues; not notified-body opinion");
        return out;
    }

    public Map<String, Object> export(UUID tenantId) {
        Map<String, Object> board = board(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "SARIF_MERGE_BOARD_EXPORT");
        out.put("generatedAt", Instant.now().toString());
        out.put("board", board);
        out.put("wave", 303);
        out.put("cue", CUE);
        return out;
    }

    /** Wave 320 — DefectDojo-style findings JSON from tagged merge board. */
    public Map<String, Object> exportDefectDojo(UUID tenantId) {
        BoardState board = boardFor(tenantId);
        List<Map<String, Object>> findings = new ArrayList<>();
        for (Map<String, Object> item : board.items.values()) {
            Map<String, Object> f = new LinkedHashMap<>();
            f.put("title", item.getOrDefault("message", item.get("ruleId")));
            f.put("severity", mapDdSeverity(String.valueOf(item.getOrDefault("severityMax", "MEDIUM"))));
            f.put("file_path", item.get("file"));
            f.put("line", item.get("line"));
            f.put("unique_id_from_tool", item.get("mergeKey"));
            f.put("vuln_id_from_tool", item.get("ruleId"));
            @SuppressWarnings("unchecked")
            List<String> articleTags = item.get("articleTags") instanceof List<?> l
                    ? (List<String>) l : List.of();
            @SuppressWarnings("unchecked")
            List<String> sources = item.get("sources") instanceof List<?> l
                    ? (List<String>) l : List.of();
            List<String> tags = new ArrayList<>(articleTags);
            tags.addAll(sources);
            f.put("tags", tags);
            findings.add(f);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "DEFECTDOJO_FINDINGS");
        out.put("generatedAt", Instant.now().toString());
        out.put("count", findings.size());
        out.put("findings", findings);
        out.put("wave", 320);
        out.put("cue", "SARIF merge → DefectDojo-style export — not DefectDojo SaaS push");
        return out;
    }

    private static String mapDdSeverity(String sev) {
        return switch (String.valueOf(sev).toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "Critical";
            case "HIGH", "ERROR" -> "High";
            case "MEDIUM", "WARNING" -> "Medium";
            default -> "Low";
        };
    }

    /** Wave 309 — counsel/authority excerpt of tagged merge items (no full board dump). */
    public Map<String, Object> excerpt(UUID tenantId) {
        BoardState board = boardFor(tenantId);
        Map<String, Integer> byArticle = new LinkedHashMap<>();
        List<Map<String, Object>> gapRows = new ArrayList<>();
        int tagged = 0;
        for (Map<String, Object> item : board.items.values()) {
            @SuppressWarnings("unchecked")
            List<String> tags = item.get("articleTags") instanceof List<?> l
                    ? (List<String>) l : List.of();
            if (tags.isEmpty()) continue;
            tagged++;
            for (String tag : tags) {
                byArticle.merge(tag, 1, Integer::sum);
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ruleId", item.get("ruleId"));
            row.put("severityMax", item.get("severityMax"));
            row.put("articleTags", tags);
            row.put("sources", item.get("sources"));
            if (gapRows.size() < 20) gapRows.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("itemCount", board.items.size());
        out.put("taggedCount", tagged);
        out.put("byArticle", byArticle);
        out.put("gapRows", gapRows);
        out.put("wave", 309);
        out.put("cue", "SARIF merge → counsel/authority excerpt — not outside-counsel work product");
        return out;
    }

    private void ingestSarif(BoardState board, String tool, Object sarif) {
        try {
            JsonNode root = mapper.valueToTree(sarif);
            if (root.isTextual()) root = mapper.readTree(root.asText());
            JsonNode runs = root.path("runs");
            if (!runs.isArray()) {
                ingestRun(board, tool, Map.of(
                        "ruleId", "unknown",
                        "file", "unknown",
                        "line", 0,
                        "severity", "MEDIUM",
                        "message", "inline"));
                return;
            }
            for (JsonNode run : runs) {
                JsonNode results = run.path("results");
                if (!results.isArray()) continue;
                for (JsonNode r : results) {
                    String ruleId = text(r, "ruleId", "rule");
                    String file = "unknown";
                    int line = 0;
                    JsonNode loc = r.path("locations");
                    if (loc.isArray() && loc.size() > 0) {
                        JsonNode phys = loc.get(0).path("physicalLocation");
                        file = text(phys.path("artifactLocation"), "uri", "unknown");
                        line = phys.path("region").path("startLine").asInt(0);
                    }
                    String level = text(r, "level", "warning");
                    String message = text(r.path("message"), "text", ruleId);
                    ingestRun(board, tool, Map.of(
                            "ruleId", ruleId,
                            "file", file,
                            "line", line,
                            "severity", levelToSeverity(level),
                            "message", message));
                }
            }
        } catch (Exception e) {
            ingestRun(board, tool, Map.of(
                    "ruleId", "parse-error",
                    "file", "unknown",
                    "line", 0,
                    "severity", "LOW",
                    "message", String.valueOf(e.getMessage())));
        }
    }

    private void ingestRun(BoardState board, String tool, Map<String, Object> finding) {
        board.tools.add(tool);
        String ruleId = String.valueOf(finding.getOrDefault("ruleId", "rule"));
        String file = String.valueOf(finding.getOrDefault("file", "unknown"));
        Object line = finding.getOrDefault("line", 0);
        String fp = ("sarif|" + tool + "|" + ruleId + "|" + file + "|" + line).toLowerCase(Locale.ROOT);
        // Cross-tool merge key ignores tool name for CVE-like rules
        String mergeKey = ("sarif|" + ruleId + "|" + file + "|" + line).toLowerCase(Locale.ROOT);
        Map<String, Object> existing = board.items.get(mergeKey);
        if (existing == null) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("fingerprint", fp);
            item.put("mergeKey", mergeKey);
            item.put("ruleId", ruleId);
            item.put("file", file);
            item.put("line", line);
            item.put("severityMax", finding.get("severity"));
            item.put("message", finding.get("message"));
            item.put("sources", new ArrayList<>(List.of(tool)));
            item.put("status", "OPEN");
            item.put("articleTags", List.of());
            board.items.put(mergeKey, item);
        } else {
            @SuppressWarnings("unchecked")
            List<String> sources = (List<String>) existing.get("sources");
            if (!sources.contains(tool)) sources.add(tool);
            existing.put("severityMax", worse(String.valueOf(existing.get("severityMax")),
                    String.valueOf(finding.get("severity"))));
        }
    }

    private static List<String> articleTagsFor(Map<String, Object> item) {
        Set<String> tags = new LinkedHashSet<>();
        @SuppressWarnings("unchecked")
        List<String> sources = (List<String>) item.getOrDefault("sources", List.of());
        String rule = String.valueOf(item.getOrDefault("ruleId", "")).toLowerCase(Locale.ROOT);
        String file = String.valueOf(item.getOrDefault("file", "")).toLowerCase(Locale.ROOT);
        String hay = (rule + " " + file + " " + String.join(" ", sources)).toLowerCase(Locale.ROOT);
        if (hay.contains("cve") || sources.contains("trivy") || sources.contains("grype")) {
            tags.add("CRA-Art20");
        }
        if (hay.contains("secret") || hay.contains("gitleaks") || hay.contains("aws-key")) {
            tags.add("CRA-Art13");
            tags.add("NIS2-Art21");
        }
        if (hay.contains("kics") || hay.contains("ckv_") || hay.contains(".tf") || hay.contains("iac")) {
            tags.add("CRA-Art13");
        }
        if (hay.contains("gatekeeper") || hay.contains("kubescape") || hay.contains("k8s")) {
            tags.add("NIS2-Art21");
        }
        if (hay.contains("prowler") || hay.contains("cspm")) {
            tags.add("DORA-Art28");
            tags.add("NIS2-Art21");
        }
        return new ArrayList<>(tags);
    }

    private static Map<String, Object> sampleSarif(String tool, String ruleId, String file, int line, String level) {
        Map<String, Object> message = Map.of("text", tool + " finding " + ruleId);
        Map<String, Object> region = Map.of("startLine", line);
        Map<String, Object> artifact = Map.of("uri", file);
        Map<String, Object> phys = Map.of("artifactLocation", artifact, "region", region);
        Map<String, Object> loc = Map.of("physicalLocation", phys);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("ruleId", ruleId);
        result.put("level", level);
        result.put("message", message);
        result.put("locations", List.of(loc));
        return Map.of("runs", List.of(Map.of("tool", Map.of("driver", Map.of("name", tool)),
                "results", List.of(result))));
    }

    private BoardState boardFor(UUID tenantId) {
        return boards.computeIfAbsent(tenantId == null ? "_global" : tenantId.toString(),
                k -> new BoardState());
    }

    private static String text(JsonNode n, String field, String def) {
        JsonNode v = n.path(field);
        return v.isMissingNode() || v.asText().isBlank() ? def : v.asText();
    }

    private static String levelToSeverity(String level) {
        return switch (level.toLowerCase(Locale.ROOT)) {
            case "error" -> "HIGH";
            case "warning" -> "MEDIUM";
            default -> "LOW";
        };
    }

    private static String worse(String a, String b) {
        return rank(b) > rank(a) ? b : a;
    }

    private static int rank(String s) {
        return switch (String.valueOf(s).toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> 4;
            case "HIGH", "ERROR" -> 3;
            case "MEDIUM", "WARNING" -> 2;
            default -> 1;
        };
    }

    private static final class BoardState {
        final LinkedHashMap<String, Map<String, Object>> items = new LinkedHashMap<>();
        final LinkedHashSet<String> tools = new LinkedHashSet<>();
    }
}
