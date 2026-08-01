package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Wave 31 — load SonarQube-style quality-gate YAML into {@link QualityGateEvaluator.GateOptions}.
 */
@Component
public class QualityGatePolicyLoader {

    private static final Logger log = LoggerFactory.getLogger(QualityGatePolicyLoader.class);

    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());

    public record LoadedPolicy(String name, String description, QualityGateEvaluator.GateOptions options, String source) {}

    public List<Map<String, Object>> listBundled() {
        List<Map<String, Object>> out = new ArrayList<>();
        for (String key : List.of("release", "strict")) {
            try {
                LoadedPolicy p = loadByName(key);
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("name", p.name());
                row.put("description", p.description());
                row.put("source", p.source());
                row.put("failAtOrAbove", p.options().failAtOrAbove().name());
                row.put("maxCritical", p.options().maxCritical());
                row.put("blockUnsignedImages", p.options().blockUnsignedImages());
                row.put("failCategories", p.options().failCategories().stream().map(Enum::name).sorted().toList());
                out.add(row);
            } catch (Exception e) {
                log.warn("quality-gate policy {}: {}", key, e.getMessage());
            }
        }
        return out;
    }

    public LoadedPolicy loadByName(String name) {
        String key = name == null || name.isBlank() ? "release" : name.trim().toLowerCase(Locale.ROOT);
        String classpath = switch (key) {
            case "strict", "quality-gate-strict" -> "policies/quality-gate-strict.yaml";
            default -> "policies/quality-gate.yaml";
        };
        try (InputStream in = new ClassPathResource(classpath).getInputStream()) {
            return parse(in, key, "classpath:" + classpath);
        } catch (Exception e) {
            log.warn("Falling back to releaseDefault for policy {}: {}", key, e.getMessage());
            return new LoadedPolicy("release", "builtin default",
                    QualityGateEvaluator.GateOptions.releaseDefault(), "builtin");
        }
    }

    public LoadedPolicy loadFromPath(Path path) {
        try (InputStream in = Files.newInputStream(path)) {
            return parse(in, path.getFileName().toString(), path.toAbsolutePath().toString());
        } catch (Exception e) {
            throw new IllegalArgumentException("Unable to load quality gate from " + path + ": " + e.getMessage(), e);
        }
    }

    public LoadedPolicy parse(InputStream in, String fallbackName, String source) throws Exception {
        JsonNode root = yaml.readTree(in);
        String name = text(root, "name", fallbackName);
        String description = text(root, "description", "");
        Severity failAt = Severity.valueOf(text(root, "failAtOrAbove", "CRITICAL").toUpperCase(Locale.ROOT));
        int maxCritical = root.has("maxCritical") ? root.get("maxCritical").asInt(0) : 0;
        boolean blockUnsigned = root.path("blockUnsignedImages").asBoolean(false);
        Set<FindingCategory> cats = EnumSet.noneOf(FindingCategory.class);
        if (root.has("failCategories") && root.get("failCategories").isArray()) {
            for (JsonNode n : root.get("failCategories")) {
                try {
                    cats.add(FindingCategory.valueOf(n.asText().trim().toUpperCase(Locale.ROOT)));
                } catch (Exception ignored) {
                }
            }
        }
        if (cats.isEmpty()) {
            cats = EnumSet.of(FindingCategory.SECRET, FindingCategory.MALICIOUS_PACKAGE);
        }
        return new LoadedPolicy(name, description,
                new QualityGateEvaluator.GateOptions(failAt, cats, maxCritical, blockUnsigned), source);
    }

    private static String text(JsonNode root, String field, String def) {
        JsonNode n = root.get(field);
        if (n == null || n.isNull() || n.asText().isBlank()) return def;
        return n.asText().trim();
    }
}
