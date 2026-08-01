package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.vulnscan.core.domain.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.Resource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Wave 36/37 — list + execute SAST / secrets / IaC rule packs (repo {@code rules/} + classpath + custom).
 */
@Service
public class RulePackService {

    private static final Logger log = LoggerFactory.getLogger(RulePackService.class);
    private final ObjectMapper yaml = new ObjectMapper(new YAMLFactory());

    public record ExecutableRule(String id, Severity severity, String message, String remediation,
                                 List<Pattern> patterns, String languages) {
    }

    public Map<String, Object> listAll() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sast", listFamily("sast"));
        out.put("secrets", listFamily("secrets"));
        out.put("iac", listFamily("iac"));
        out.put("cue", "Wave 37 rule packs — loaded by builtins + custom upload");
        return out;
    }

    public List<Map<String, Object>> listFamily(String family) {
        String key = normalizeFamily(family);
        List<Map<String, Object>> rules = new ArrayList<>();
        for (Path dir : ruleDirs(key)) {
            if (!Files.isDirectory(dir)) continue;
            try (var stream = Files.list(dir)) {
                stream.filter(p -> p.toString().endsWith(".yaml") || p.toString().endsWith(".yml"))
                        .sorted()
                        .forEach(p -> loadFile(p).ifPresent(rules::add));
            } catch (Exception e) {
                log.debug("rules dir {}: {}", dir, e.getMessage());
            }
        }
        if (rules.isEmpty()) {
            try {
                PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
                Resource[] resources = resolver.getResources("classpath:rules/" + key + "/*.{yaml,yml}");
                for (Resource r : resources) {
                    try (InputStream in = r.getInputStream()) {
                        parse(in, r.getFilename()).ifPresent(rules::add);
                    }
                }
            } catch (Exception e) {
                log.warn("classpath rules/{}: {}", key, e.getMessage());
            }
        }
        return rules;
    }

    public List<ExecutableRule> executableRules(String family) {
        String key = normalizeFamily(family);
        List<ExecutableRule> out = new ArrayList<>();
        for (Path dir : ruleDirs(key)) {
            if (!Files.isDirectory(dir)) continue;
            try (var stream = Files.list(dir)) {
                stream.filter(p -> p.toString().endsWith(".yaml") || p.toString().endsWith(".yml"))
                        .sorted()
                        .forEach(p -> loadExecutable(p).ifPresent(out::add));
            } catch (Exception e) {
                log.debug("exec rules {}: {}", dir, e.getMessage());
            }
        }
        if (out.isEmpty()) {
            try {
                PathMatchingResourcePatternResolver resolver = new PathMatchingResourcePatternResolver();
                Resource[] resources = resolver.getResources("classpath:rules/" + key + "/*.{yaml,yml}");
                for (Resource r : resources) {
                    try (InputStream in = r.getInputStream()) {
                        parseExecutable(in, r.getFilename()).ifPresent(out::add);
                    }
                }
            } catch (Exception e) {
                log.warn("classpath exec rules/{}: {}", key, e.getMessage());
            }
        }
        return out;
    }

    public Map<String, Object> upload(String family, String yamlBody, String actor) {
        String key = normalizeFamily(family);
        Map<String, Object> validated = validate(yamlBody);
        if (!Boolean.TRUE.equals(validated.get("valid"))) {
            throw new IllegalArgumentException(String.valueOf(validated.get("error")));
        }
        String id = String.valueOf(validated.getOrDefault("id", "custom-" + System.currentTimeMillis()));
        String safe = id.replaceAll("[^a-zA-Z0-9._-]", "_");
        Path dir = Path.of("data", "custom-rules", key);
        try {
            Files.createDirectories(dir);
            Path file = dir.resolve(safe + ".yaml");
            Files.writeString(file, yamlBody, StandardCharsets.UTF_8);
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("id", id);
            out.put("family", key);
            out.put("file", file.toString());
            out.put("uploadedBy", actor);
            out.put("cue", "Custom rule uploaded — builtins pick it up on next scan");
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to store custom rule: " + e.getMessage(), e);
        }
    }

    /** Wave 47 — rule pack health: counts, parse errors, languages. */
    public Map<String, Object> health() {
        Map<String, Object> out = new LinkedHashMap<>();
        List<Map<String, Object>> families = new ArrayList<>();
        int total = 0;
        int errors = 0;
        for (String family : List.of("sast", "secrets", "iac")) {
            Map<String, Object> row = familyHealth(family);
            families.add(row);
            total += ((Number) row.getOrDefault("ruleCount", 0)).intValue();
            errors += ((Number) row.getOrDefault("parseErrors", 0)).intValue();
        }
        out.put("families", families);
        out.put("ruleCount", total);
        out.put("parseErrors", errors);
        out.put("healthy", errors == 0 && total > 0);
        out.put("cue", "Semgrep-style builtin rule pack health — not a SaaS rule registry");
        return out;
    }

    /** Wave 47 — validate custom YAML before store. */
    public Map<String, Object> validate(String yamlBody) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (yamlBody == null || yamlBody.isBlank()) {
            out.put("valid", false);
            out.put("error", "YAML body required");
            return out;
        }
        try {
            JsonNode root = yaml.readTree(yamlBody);
            String id = text(root, "id", "");
            if (id.isBlank()) {
                out.put("valid", false);
                out.put("error", "id is required");
                return out;
            }
            List<String> issues = new ArrayList<>();
            if (!root.has("patterns") || !root.get("patterns").isArray() || root.get("patterns").isEmpty()) {
                issues.add("patterns array required");
            } else {
                int ok = 0;
                for (JsonNode n : root.get("patterns")) {
                    if (compilePattern(n.asText()).isPresent()) ok++;
                    else issues.add("uncompilable pattern: " + n.asText());
                }
                out.put("patternCount", ok);
            }
            List<String> langs = new ArrayList<>();
            if (root.has("languages") && root.get("languages").isArray()) {
                root.get("languages").forEach(n -> langs.add(n.asText()));
            }
            out.put("id", id);
            out.put("severity", text(root, "severity", "MEDIUM"));
            out.put("languages", langs);
            out.put("issues", issues);
            out.put("valid", issues.isEmpty());
            if (!issues.isEmpty()) out.put("error", String.join("; ", issues));
            out.put("cue", "Rule YAML validation — dry-run, not stored");
            return out;
        } catch (Exception e) {
            out.put("valid", false);
            out.put("error", "Invalid YAML: " + e.getMessage());
            return out;
        }
    }

    /**
     * Wave 47 — dry-run a rule pack (YAML body or family) against fixture text/path.
     */
    public Map<String, Object> test(Map<String, Object> body) {
        if (body == null) throw new IllegalArgumentException("body required");
        String family = body.get("family") == null ? "sast" : String.valueOf(body.get("family"));
        String fixture = body.get("fixture") == null ? "" : String.valueOf(body.get("fixture"));
        if (fixture.isBlank() && body.get("path") != null) {
            try {
                fixture = Files.readString(Path.of(String.valueOf(body.get("path"))), StandardCharsets.UTF_8);
            } catch (Exception e) {
                throw new IllegalArgumentException("Cannot read path: " + e.getMessage());
            }
        }
        if (fixture.isBlank()) {
            fixture = "Statement.execute(\"select * from users where id=\" + userId);\n";
        }
        List<ExecutableRule> rules = new ArrayList<>();
        if (body.get("yaml") != null) {
            Map<String, Object> v = validate(String.valueOf(body.get("yaml")));
            if (!Boolean.TRUE.equals(v.get("valid"))) {
                throw new IllegalArgumentException(String.valueOf(v.get("error")));
            }
            try {
                parseExecutable(
                        new java.io.ByteArrayInputStream(String.valueOf(body.get("yaml")).getBytes(StandardCharsets.UTF_8)),
                        String.valueOf(v.get("id"))
                ).ifPresent(rules::add);
            } catch (Exception e) {
                throw new IllegalArgumentException("Cannot parse yaml for test: " + e.getMessage());
            }
        } else {
            rules.addAll(executableRules(family));
        }
        List<Map<String, Object>> hits = new ArrayList<>();
        String[] lines = fixture.split("\n", -1);
        for (ExecutableRule er : rules) {
            for (int i = 0; i < lines.length; i++) {
                String line = lines[i];
                for (Pattern p : er.patterns()) {
                    if (p.matcher(line).find()) {
                        Map<String, Object> hit = new LinkedHashMap<>();
                        hit.put("ruleId", er.id());
                        hit.put("severity", er.severity().name());
                        hit.put("line", i + 1);
                        hit.put("snippet", line.length() > 160 ? line.substring(0, 160) + "…" : line);
                        hit.put("message", er.message());
                        hits.add(hit);
                        break;
                    }
                }
                if (hits.size() >= 50) break;
            }
            if (hits.size() >= 50) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("family", normalizeFamily(family));
        out.put("rulesTested", rules.size());
        out.put("hitCount", hits.size());
        out.put("hits", hits);
        out.put("cue", "Rule pack dry-run test — no scan persisted");
        return out;
    }

    private Map<String, Object> familyHealth(String family) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("family", family);
        row.put("source", "rules/" + family + " + data/custom-rules/" + family + " + classpath");
        List<Map<String, Object>> loaded = listFamily(family);
        int parseErrors = 0;
        List<String> errorFiles = new ArrayList<>();
        for (Path dir : ruleDirs(family)) {
            if (!Files.isDirectory(dir)) continue;
            try (var stream = Files.list(dir)) {
                for (Path p : stream.filter(x -> x.toString().endsWith(".yaml") || x.toString().endsWith(".yml")).toList()) {
                    if (loadFile(p).isEmpty()) {
                        parseErrors++;
                        errorFiles.add(p.getFileName().toString());
                    }
                }
            } catch (Exception ignored) {
            }
        }
        List<String> languages = new ArrayList<>();
        for (Map<String, Object> r : loaded) {
            Object langs = r.get("languages");
            if (langs instanceof List<?> list) {
                for (Object o : list) {
                    String s = String.valueOf(o);
                    if (!languages.contains(s)) languages.add(s);
                }
            }
        }
        row.put("ruleCount", loaded.size());
        row.put("executableCount", executableRules(family).size());
        row.put("parseErrors", parseErrors);
        row.put("errorFiles", errorFiles);
        row.put("languages", languages);
        row.put("lastScanUse", "builtin-" + family + " on CODE/IAC scans when enabled");
        return row;
    }

    private List<Path> ruleDirs(String key) {
        return List.of(
                Path.of("rules", key),
                Path.of("data", "custom-rules", key)
        );
    }

    private String normalizeFamily(String family) {
        String key = family == null ? "sast" : family.trim().toLowerCase(Locale.ROOT);
        if (!List.of("sast", "secrets", "iac").contains(key)) {
            throw new IllegalArgumentException("family must be sast|secrets|iac");
        }
        return key;
    }

    private Optional<Map<String, Object>> loadFile(Path path) {
        try (InputStream in = Files.newInputStream(path)) {
            return parse(in, path.getFileName().toString());
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private Optional<ExecutableRule> loadExecutable(Path path) {
        try (InputStream in = Files.newInputStream(path)) {
            return parseExecutable(in, path.getFileName().toString());
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private Optional<Map<String, Object>> parse(InputStream in, String filename) {
        try {
            JsonNode root = yaml.readTree(in);
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", text(root, "id", filename));
            m.put("severity", text(root, "severity", "MEDIUM"));
            m.put("category", text(root, "category", "SAST"));
            m.put("message", text(root, "message", ""));
            m.put("remediation", text(root, "remediation", ""));
            if (root.has("languages") && root.get("languages").isArray()) {
                List<String> langs = new ArrayList<>();
                root.get("languages").forEach(n -> langs.add(n.asText()));
                m.put("languages", langs);
            }
            if (root.has("patterns") && root.get("patterns").isArray()) {
                m.put("patternCount", root.get("patterns").size());
            }
            m.put("file", filename);
            return Optional.of(m);
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private Optional<ExecutableRule> parseExecutable(InputStream in, String filename) {
        try {
            JsonNode root = yaml.readTree(in);
            String id = text(root, "id", filename);
            Severity sev = parseSev(text(root, "severity", "MEDIUM"));
            String message = text(root, "message", id);
            String remediation = text(root, "remediation", "");
            List<Pattern> patterns = new ArrayList<>();
            if (root.has("patterns") && root.get("patterns").isArray()) {
                for (JsonNode n : root.get("patterns")) {
                    compilePattern(n.asText()).ifPresent(patterns::add);
                }
            }
            if (patterns.isEmpty()) return Optional.empty();
            String langs = "ANY";
            if (root.has("languages") && root.get("languages").isArray()) {
                List<String> L = new ArrayList<>();
                root.get("languages").forEach(x -> L.add(x.asText().toUpperCase(Locale.ROOT)));
                langs = String.join(",", L);
            }
            return Optional.of(new ExecutableRule(id, sev, message, remediation, patterns, langs));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private Optional<Pattern> compilePattern(String raw) {
        if (raw == null || raw.isBlank()) return Optional.empty();
        try {
            return Optional.of(Pattern.compile(raw, Pattern.CASE_INSENSITIVE));
        } catch (Exception e) {
            try {
                return Optional.of(Pattern.compile(Pattern.quote(raw), Pattern.CASE_INSENSITIVE));
            } catch (Exception e2) {
                return Optional.empty();
            }
        }
    }

    private static Severity parseSev(String s) {
        try {
            return Severity.valueOf(s.trim().toUpperCase(Locale.ROOT));
        } catch (Exception e) {
            return Severity.MEDIUM;
        }
    }

    private static String text(JsonNode root, String field, String def) {
        JsonNode n = root.get(field);
        if (n == null || n.isNull() || n.asText().isBlank()) return def;
        return n.asText().trim();
    }
}
