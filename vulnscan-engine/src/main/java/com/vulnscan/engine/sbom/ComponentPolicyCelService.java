package com.vulnscan.engine.sbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 354 — Component policy CEL-lite (Dependency-Track policy deepen).
 * Evaluates simple rule expressions against CycloneDX components — not full CEL/Rego SaaS.
 *
 * Supported rule types: REQUIRE_HASH, DENY_LICENSE, REQUIRE_PURL, MAX_COMPONENTS.
 * Optional {@code cel} string cues: {@code has_hash}, {@code has_purl}, {@code license_denied}.
 */
@Service
public class ComponentPolicyCelService {

    public static final String CUE =
            "Component policy CEL-lite — rule evaluate on SBOM components; not OPA/Rego SaaS / not DT policy engine";

    private static final Set<String> DEFAULT_DENY = Set.of(
            "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0", "AGPL-3.0-only");

    private final SbomRepository sbomRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public ComponentPolicyCelService(SbomRepository sbomRepository, AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID sbomId = parseUuid(body == null ? null : body.get("sbomId"));
        if (sbomId == null) throw new IllegalArgumentException("sbomId is required");
        SbomEntity s = sbomRepository.findById(sbomId)
                .orElseThrow(() -> new IllegalArgumentException("SBOM not found"));

        List<Map<String, Object>> rules = defaultRules(body);
        List<Map<String, Object>> violations = new ArrayList<>();
        int components = 0;
        int withHash = 0;
        int withPurl = 0;

        try {
            JsonNode root = mapper.readTree(s.getContent() == null ? "{}" : s.getContent());
            if (root.has("components") && root.get("components").isArray()) {
                for (JsonNode comp : root.get("components")) {
                    components++;
                    boolean hasHash = hasHash(comp);
                    boolean hasPurl = comp.hasNonNull("purl") && !comp.get("purl").asText().isBlank();
                    if (hasHash) withHash++;
                    if (hasPurl) withPurl++;
                    String license = extractLicense(comp);
                    String name = comp.path("name").asText("");

                    for (Map<String, Object> rule : rules) {
                        String type = String.valueOf(rule.getOrDefault("type", "")).toUpperCase(Locale.ROOT);
                        String cel = rule.get("cel") == null ? "" : String.valueOf(rule.get("cel"));
                        boolean hit = false;
                        String reason = null;
                        if ("REQUIRE_HASH".equals(type) || cel.contains("has_hash")) {
                            if (!hasHash) {
                                hit = true;
                                reason = "missing component hash";
                            }
                        }
                        if ("REQUIRE_PURL".equals(type) || cel.contains("has_purl")) {
                            if (!hasPurl) {
                                hit = true;
                                reason = "missing purl";
                            }
                        }
                        if ("DENY_LICENSE".equals(type) || cel.contains("license_denied")) {
                            @SuppressWarnings("unchecked")
                            List<String> denied = rule.get("licenses") instanceof List<?> l
                                    ? l.stream().map(String::valueOf).toList() : List.copyOf(DEFAULT_DENY);
                            if (license != null && denied.stream().anyMatch(d ->
                                    d.equalsIgnoreCase(license) || license.toUpperCase(Locale.ROOT).contains(d.toUpperCase(Locale.ROOT)))) {
                                hit = true;
                                reason = "denied license " + license;
                            }
                        }
                        if ("MAX_COMPONENTS".equals(type)) {
                            int max = rule.get("max") instanceof Number n ? n.intValue() : 10_000;
                            if (components > max) {
                                hit = true;
                                reason = "component count exceeds max=" + max;
                            }
                        }
                        if (hit) {
                            Map<String, Object> v = new LinkedHashMap<>();
                            v.put("rule", type.isEmpty() ? cel : type);
                            v.put("component", name);
                            v.put("license", license);
                            v.put("reason", reason);
                            v.put("severity", rule.getOrDefault("severity", "MEDIUM"));
                            violations.add(v);
                            if (violations.size() >= 100) break;
                        }
                    }
                    if (violations.size() >= 100) break;
                }
            }
        } catch (Exception e) {
            throw new IllegalStateException("Policy evaluate failed: " + e.getMessage(), e);
        }

        boolean passed = violations.isEmpty();
        if (!dryRun) {
            auditService.record("COMPONENT_POLICY_CEL", actor, "ComponentPolicy", sbomId.toString(),
                    "passed=" + passed + " violations=" + violations.size(), tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("sbomId", sbomId.toString());
        out.put("passed", passed);
        out.put("components", components);
        out.put("withHash", withHash);
        out.put("withPurl", withPurl);
        out.put("rulesEvaluated", rules.size());
        out.put("violationCount", violations.size());
        out.put("violations", violations);
        out.put("wave", 354);
        out.put("cue", CUE);
        out.put("euArticleTags", List.of("CRA-Art13", "CRA-Art20"));
        return out;
    }

    private static List<Map<String, Object>> defaultRules(Map<String, Object> body) {
        if (body != null && body.get("rules") instanceof List<?> list && !list.isEmpty()) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Object o : list) {
                if (o instanceof Map<?, ?> m) {
                    Map<String, Object> row = new LinkedHashMap<>();
                    m.forEach((k, v) -> row.put(String.valueOf(k), v));
                    out.add(row);
                }
            }
            if (!out.isEmpty()) return out;
        }
        return List.of(
                Map.of("type", "REQUIRE_HASH", "severity", "MEDIUM"),
                Map.of("type", "DENY_LICENSE", "licenses", List.copyOf(DEFAULT_DENY), "severity", "HIGH")
        );
    }

    private static boolean hasHash(JsonNode comp) {
        return (comp.has("hashes") && comp.get("hashes").isArray() && !comp.get("hashes").isEmpty())
                || comp.hasNonNull("sha256");
    }

    private static String extractLicense(JsonNode comp) {
        if (!comp.has("licenses") || !comp.get("licenses").isArray() || comp.get("licenses").isEmpty()) {
            return null;
        }
        JsonNode first = comp.get("licenses").get(0);
        if (first.has("license")) {
            JsonNode lic = first.get("license");
            if (lic.hasNonNull("id")) return lic.get("id").asText();
            if (lic.hasNonNull("name")) return lic.get("name").asText();
        }
        if (first.hasNonNull("expression")) return first.get("expression").asText();
        return null;
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        try {
            return UUID.fromString(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }
}
