package com.vulnscan.engine.supplychain;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wave 42/57 — in-toto / SLSA predicate parse + DSSE unwrap (lite verifier input).
 */
public final class AttestationCueParser {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private AttestationCueParser() {}

    public static Map<String, Object> parse(String json) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("present", false);
        out.put("slsa", false);
        out.put("subjects", List.of());
        if (json == null || json.isBlank()) return out;
        try {
            JsonNode root = MAPPER.readTree(json.trim());
            // DSSE envelope: decode payload
            if (root.has("payload") && root.path("predicate").isMissingNode()) {
                String payloadB64 = root.path("payload").asText("");
                if (!payloadB64.isBlank()) {
                    try {
                        JsonNode envelope = root;
                        byte[] decoded = Base64.getDecoder().decode(payloadB64);
                        root = MAPPER.readTree(new String(decoded, StandardCharsets.UTF_8));
                        out.put("dsseUnwrapped", true);
                        out.put("payloadType", text(envelope, "payloadType"));
                    } catch (Exception e) {
                        String blob = json.toLowerCase(Locale.ROOT);
                        out.put("present", blob.contains("attestation") || blob.contains("slsa") || blob.contains("in-toto"));
                        out.put("slsa", blob.contains("slsa.dev") || blob.contains("slsa"));
                        out.put("predicateType", guessType(blob));
                        out.put("parseError", "DSSE payload decode failed: " + e.getMessage());
                        return out;
                    }
                }
            }

            JsonNode predicate = root.path("predicate");
            String predicateType = text(root, "predicateType");
            if (predicateType.isBlank() && root.has("predicateType")) {
                predicateType = root.path("predicateType").asText("");
            }
            out.put("present", !predicate.isMissingNode() || !predicateType.isBlank()
                    || root.has("statement") || root.has("_type") || root.has("subject"));
            String typeLower = predicateType.toLowerCase(Locale.ROOT);
            boolean slsa = typeLower.contains("slsa") || typeLower.contains("slsa.dev")
                    || json.toLowerCase(Locale.ROOT).contains("slsa.dev");
            out.put("slsa", slsa);
            out.put("predicateType", predicateType.isBlank() ? null : predicateType);
            out.put("statementType", text(root, "_type"));

            List<Map<String, Object>> subjects = parseSubjects(root.path("subject"));
            out.put("subjects", subjects);
            out.put("subjectDigests", subjects.stream()
                    .map(s -> String.valueOf(s.get("sha256")))
                    .filter(d -> d != null && !d.isBlank() && !"null".equals(d))
                    .toList());

            String builderId = extractBuilderId(predicate);
            out.put("builderId", builderId == null || builderId.isBlank() ? null : builderId);
            String buildType = text(predicate, "buildType");
            if (buildType.isBlank()) {
                buildType = text(predicate.path("buildDefinition"), "buildType");
            }
            out.put("buildType", buildType.isBlank() ? null : buildType);

            JsonNode materials = predicate.path("materials");
            if (materials.isMissingNode()) {
                materials = predicate.path("buildDefinition").path("resolvedDependencies");
            }
            out.put("materialsCount", materials.isArray() ? materials.size() : 0);

            int levelCue = 0;
            if (slsa || out.get("present") == Boolean.TRUE) levelCue = 1;
            if (builderId != null && !builderId.isBlank()) levelCue = Math.max(levelCue, 2);
            if (!subjects.isEmpty() && builderId != null && !builderId.isBlank()
                    && buildType != null && !buildType.isBlank()) {
                levelCue = 3;
            }
            out.put("slsaLevelCue", levelCue);
            return out;
        } catch (Exception e) {
            String blob = json.toLowerCase(Locale.ROOT);
            out.put("present", blob.contains("slsa") || blob.contains("attestation"));
            out.put("slsa", blob.contains("slsa"));
            out.put("parseError", e.getMessage());
            return out;
        }
    }

    private static String extractBuilderId(JsonNode predicate) {
        if (predicate == null || predicate.isMissingNode()) return null;
        String id = text(predicate.path("builder"), "id");
        if (!id.isBlank()) return id;
        id = text(predicate.path("runDetails").path("builder"), "id");
        if (!id.isBlank()) return id;
        return null;
    }

    private static List<Map<String, Object>> parseSubjects(JsonNode subject) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (subject == null || !subject.isArray()) return out;
        for (JsonNode s : subject) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", text(s, "name"));
            JsonNode digest = s.path("digest");
            String sha = "";
            if (digest.isObject()) {
                sha = text(digest, "sha256");
                if (sha.isBlank()) sha = text(digest, "sha512");
            }
            row.put("sha256", sha.isBlank() ? null : normalizeDigest(sha));
            out.add(row);
        }
        return out;
    }

    public static String normalizeDigest(String raw) {
        if (raw == null) return null;
        String d = raw.trim().toLowerCase(Locale.ROOT);
        if (d.startsWith("sha256:")) d = d.substring("sha256:".length());
        return d;
    }

    public static String extractDigestFromImage(String image) {
        if (image == null) return null;
        int at = image.lastIndexOf("@sha256:");
        if (at < 0) return null;
        return normalizeDigest(image.substring(at + 1));
    }

    private static String text(JsonNode n, String field) {
        if (n == null || n.isMissingNode()) return "";
        JsonNode v = n.path(field);
        return v.isMissingNode() || v.isNull() ? "" : v.asText("");
    }

    private static String guessType(String blob) {
        if (blob.contains("slsa.dev")) return "https://slsa.dev/provenance/v1";
        if (blob.contains("in-toto")) return "https://in-toto.io/Statement/v1";
        return null;
    }
}
