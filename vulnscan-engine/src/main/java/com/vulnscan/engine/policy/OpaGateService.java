package com.vulnscan.engine.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.engine.external.ProcessRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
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

/**
 * Wave 36 — OPA/Rego policy-as-code gates.
 * Prefers {@code opa eval} when installed; otherwise applies builtin semantics matching bundled policies.
 */
@Service
public class OpaGateService {

    private static final Logger log = LoggerFactory.getLogger(OpaGateService.class);

    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public OpaGateService(ProcessRunner processRunner) {
        this.processRunner = processRunner;
    }

    public List<Map<String, Object>> listPolicies() {
        return gallery().stream()
                .map(g -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("name", g.get("name"));
                    row.put("source", g.get("source"));
                    row.put("engine", processRunner.commandExists("opa") ? "opa" : "builtin-rego-semantics");
                    row.put("summary", g.get("summary"));
                    return row;
                })
                .toList();
    }

    /** Wave 44 — OPA pack gallery with descriptions for CI UX. */
    public List<Map<String, Object>> gallery() {
        List<Map<String, Object>> out = new ArrayList<>();
        out.add(pack("release", "Release gate",
                "Block CRITICAL, SECRET, and MALICIOUS_PACKAGE — default merge/release gate"));
        out.add(pack("strict", "Strict gate",
                "Block HIGH+, secrets, and unsigned images — harden for prod deploy"));
        out.add(pack("ci", "CI pack",
                "Block CRITICAL + SECRET; allow up to 5 HIGH — PR pipeline friendly"));
        return out;
    }

    private static Map<String, Object> pack(String name, String title, String summary) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("name", name);
        m.put("title", title);
        m.put("summary", summary);
        m.put("source", "classpath:policies/opa/" + name + ".rego");
        m.put("path", "policies/opa/" + name + ".rego");
        return m;
    }

    public Map<String, Object> evaluate(List<FindingEntity> findings, String policyName) {
        String policy = policyName == null || policyName.isBlank() ? "release" : policyName.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> input = buildInput(findings);
        if (processRunner.commandExists("opa")) {
            try {
                return evaluateWithOpa(input, policy, null);
            } catch (Exception e) {
                log.warn("opa eval failed, falling back to builtin: {}", e.getMessage());
            }
        }
        return evaluateBuiltin(input, policy);
    }

    /**
     * Wave 90 — evaluate with explicit Rego text (catalog packs). Falls back to named builtin for release|strict|ci.
     */
    public Map<String, Object> evaluateWithRego(List<FindingEntity> findings, String policyName, String regoText) {
        String policy = policyName == null || policyName.isBlank() ? "custom" : policyName.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> input = buildInput(findings);
        if (regoText != null && !regoText.isBlank() && processRunner.commandExists("opa")) {
            try {
                return evaluateWithOpa(input, policy, regoText);
            } catch (Exception e) {
                log.warn("opa eval (custom rego) failed, falling back: {}", e.getMessage());
            }
        }
        if ("release".equals(policy) || "strict".equals(policy) || "ci".equals(policy)) {
            return evaluateBuiltin(input, policy);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", false);
        out.put("policy", policy);
        out.put("engine", "unavailable");
        out.put("violations", List.of("Custom OPA pack requires opa CLI — install opa or use release|strict|ci"));
        out.put("cue", "Custom Rego needs opa binary for Wave 90 catalog packs");
        return out;
    }

    private Map<String, Object> evaluateWithOpa(Map<String, Object> input, String policy, String regoOverride)
            throws Exception {
        Path tmpIn = Files.createTempFile("vulnscan-opa-in-", ".json");
        Path tmpPolicy = Files.createTempFile("vulnscan-opa-", ".rego");
        try {
            Files.writeString(tmpIn, mapper.writeValueAsString(input));
            String rego = regoOverride != null && !regoOverride.isBlank() ? regoOverride : loadRego(policy);
            Files.writeString(tmpPolicy, rego);
            ProcessRunner.ProcessOutcome allowOut = processRunner.run(List.of(
                    "opa", "eval", "-f", "pretty", "-d", tmpPolicy.toString(),
                    "-i", tmpIn.toString(), "data.vulnscan.gate.allow"
            ), 15);
            ProcessRunner.ProcessOutcome violOut = processRunner.run(List.of(
                    "opa", "eval", "-f", "json", "-d", tmpPolicy.toString(),
                    "-i", tmpIn.toString(), "data.vulnscan.gate.violations"
            ), 15);
            boolean allowed = allowOut.success() && allowOut.stdout().trim().equalsIgnoreCase("true");
            List<String> violations = parseOpaViolations(violOut.stdout());
            if (!allowed && violations.isEmpty()) {
                violations = List.of("OPA policy " + policy + " denied");
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("passed", allowed);
            out.put("policy", policy);
            out.put("engine", "opa");
            out.put("violations", violations);
            out.put("cue", "OPA/Rego gate via opa CLI");
            return out;
        } finally {
            Files.deleteIfExists(tmpIn);
            Files.deleteIfExists(tmpPolicy);
        }
    }

    private Map<String, Object> evaluateBuiltin(Map<String, Object> input, String policy) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> findings = (List<Map<String, Object>>) input.getOrDefault("findings", List.of());
        List<String> violations = new ArrayList<>();
        long critical = findings.stream().filter(f -> "CRITICAL".equals(f.get("severity"))).count();
        long high = findings.stream().filter(f -> "HIGH".equals(f.get("severity"))).count();
        long secrets = findings.stream().filter(f -> "SECRET".equals(f.get("category"))).count();
        long malicious = findings.stream().filter(f -> "MALICIOUS_PACKAGE".equals(f.get("category"))).count();
        long unsigned = findings.stream().filter(f ->
                "PROVENANCE".equals(f.get("category"))
                        && String.valueOf(f.getOrDefault("subCategory", "")).toUpperCase(Locale.ROOT).contains("UNSIGNED")
        ).count();

        if ("strict".equals(policy)) {
            if (critical + high > 0) violations.add("HIGH+ findings " + (critical + high) + " (strict gate)");
            if (secrets > 0) violations.add("Secrets present count=" + secrets);
            if (unsigned > 0) violations.add("Unsigned images blocked count=" + unsigned);
        } else if ("ci".equals(policy)) {
            if (critical > 0) violations.add("Critical findings " + critical + " exceed max 0 (ci pack)");
            if (secrets > 0) violations.add("Secrets blocked in CI count=" + secrets);
            if (high > 5) violations.add("HIGH findings " + high + " exceed CI max 5");
        } else {
            if (critical > 0) violations.add("Critical findings " + critical + " exceed max 0");
            if (secrets > 0) violations.add("Forbidden category SECRET count=" + secrets);
            if (malicious > 0) violations.add("Forbidden category MALICIOUS_PACKAGE count=" + malicious);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("passed", violations.isEmpty());
        out.put("policy", policy);
        out.put("engine", "builtin-rego-semantics");
        out.put("violations", violations);
        out.put("cue", "OPA gate builtin fallback — install opa for full Rego eval");
        return out;
    }

    private Map<String, Object> buildInput(List<FindingEntity> findings) {
        List<Map<String, Object>> rows = new ArrayList<>();
        if (findings != null) {
            for (FindingEntity f : findings) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("severity", f.getSeverity() == null ? Severity.INFO.name() : f.getSeverity().name());
                row.put("category", f.getCategory() == null ? FindingCategory.INFO.name() : f.getCategory().name());
                row.put("subCategory", f.getSubCategory() == null ? "" : f.getSubCategory());
                row.put("title", f.getTitle());
                rows.add(row);
            }
        }
        return Map.of("findings", rows);
    }

    /** Wave 90 — load bundled classpath Rego for catalog sync. */
    public String loadBundledRego(String policy) {
        try {
            return loadRego(policy);
        } catch (Exception e) {
            return "# unavailable: " + e.getMessage() + "\npackage vulnscan.gate\ndefault allow := true\n";
        }
    }

    private String loadRego(String policy) throws Exception {
        String name = switch (policy == null ? "release" : policy.toLowerCase(Locale.ROOT)) {
            case "strict" -> "strict";
            case "ci" -> "ci";
            default -> "release";
        };
        String path = "policies/opa/" + name + ".rego";
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private List<String> parseOpaViolations(String stdout) {
        List<String> out = new ArrayList<>();
        if (stdout == null || stdout.isBlank()) return out;
        try {
            JsonNode root = mapper.readTree(stdout);
            JsonNode result = root.path("result");
            if (result.isArray() && !result.isEmpty()) {
                JsonNode expressions = result.get(0).path("expressions");
                if (expressions.isArray() && !expressions.isEmpty()) {
                    JsonNode value = expressions.get(0).path("value");
                    if (value.isArray()) {
                        for (JsonNode n : value) out.add(n.asText());
                    } else if (value.isTextual()) {
                        out.add(value.asText());
                    }
                }
            }
        } catch (Exception e) {
            // ignore parse errors
        }
        return out;
    }
}
