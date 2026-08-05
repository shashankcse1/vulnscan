package com.vulnscan.engine.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.SemgrepRulesetBindingEntity;
import com.vulnscan.core.entity.SemgrepRulesetEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SemgrepRulesetBindingRepository;
import com.vulnscan.core.repository.SemgrepRulesetRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 67 — Semgrep project ruleset registry lite.
 * Catalog + app bindings + resolve into CLI --config args (not Semgrep App SaaS).
 */
@Service
public class SemgrepRulesetService {

    private static final List<Map<String, String>> BUNDLED = List.of(
            Map.of("name", "auto", "description", "Semgrep --config auto", "configs", "auto"),
            Map.of("name", "p/ci", "description", "CI pack", "configs", "p/ci"),
            Map.of("name", "p/security-audit", "description", "Security audit pack", "configs", "p/security-audit"),
            Map.of("name", "p/owasp-top-ten", "description", "OWASP Top 10 pack", "configs", "p/owasp-top-ten"),
            Map.of("name", "p/secrets", "description", "Secrets pack", "configs", "p/secrets")
    );

    private final SemgrepRulesetRepository rulesetRepository;
    private final SemgrepRulesetBindingRepository bindingRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public SemgrepRulesetService(SemgrepRulesetRepository rulesetRepository,
                                 SemgrepRulesetBindingRepository bindingRepository,
                                 ApplicationRepository applicationRepository,
                                 AuditService auditService) {
        this.rulesetRepository = rulesetRepository;
        this.bindingRepository = bindingRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> list(UUID tenantId, String kind, Boolean enabled) {
        ensureBundled();
        List<SemgrepRulesetEntity> rows = tenantId == null
                ? rulesetRepository.findAll()
                : rulesetRepository.findByTenantIdOrTenantIdIsNullOrderByNameAsc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<Map<String, Object>> bundled = new ArrayList<>();
        for (SemgrepRulesetEntity e : rows) {
            if (kind != null && !kind.isBlank() && !kind.equalsIgnoreCase(e.getKind())) continue;
            if (enabled != null && e.isEnabled() != enabled) continue;
            Map<String, Object> v = toView(e);
            items.add(v);
            if (e.isBundled()) bundled.add(v);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("rulesets", items);
        out.put("bundled", bundled);
        out.put("cue", "Semgrep project ruleset registry — App catalog sync via /integrations/semgrep (Wave 86)");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        return toView(require(id));
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String name = str(body, "name");
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        List<String> configs = parseConfigs(body.get("configs"));
        String inline = str(body, "inlineYaml");
        if (configs.isEmpty() && (inline == null || inline.isBlank())) {
            throw new IllegalArgumentException("configs or inlineYaml required");
        }
        SemgrepRulesetEntity e = new SemgrepRulesetEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setDescription(str(body, "description"));
        e.setKind(normalizeKind(str(body, "kind")));
        e.setConfigsJson(writeJson(configs.isEmpty() && inline != null ? List.of("inline") : configs));
        e.setInlineYaml(inline);
        e.setLanguagesJson(writeJson(parseStringList(body.get("languages"))));
        e.setBundled(false);
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setSource("MANUAL");
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        rulesetRepository.save(e);
        auditService.record("SEMGREP_RULESET_CREATED", actor, "SemgrepRuleset", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Ruleset created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        SemgrepRulesetEntity e = require(id);
        if (e.isBundled()) {
            if (body != null && body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            } else {
                throw new IllegalArgumentException("Bundled rulesets only support enabled toggle");
            }
        } else if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("description") != null) e.setDescription(String.valueOf(body.get("description")));
            if (body.get("kind") != null) e.setKind(normalizeKind(String.valueOf(body.get("kind"))));
            if (body.get("configs") != null) e.setConfigsJson(writeJson(parseConfigs(body.get("configs"))));
            if (body.get("inlineYaml") != null) e.setInlineYaml(String.valueOf(body.get("inlineYaml")));
            if (body.get("languages") != null) e.setLanguagesJson(writeJson(parseStringList(body.get("languages"))));
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        }
        e.setUpdatedAt(Instant.now());
        rulesetRepository.save(e);
        auditService.record("SEMGREP_RULESET_UPDATED", actor, "SemgrepRuleset", id.toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Ruleset updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor, UUID tenantId) {
        SemgrepRulesetEntity e = require(id);
        if (e.isBundled()) {
            e.setEnabled(false);
            e.setUpdatedAt(Instant.now());
            rulesetRepository.save(e);
            return Map.of("deleted", false, "disabled", true, "id", id.toString(),
                    "cue", "Bundled ruleset soft-disabled");
        }
        rulesetRepository.delete(e);
        auditService.record("SEMGREP_RULESET_DELETED", actor, "SemgrepRuleset", id.toString(),
                e.getName(), tenantId);
        return Map.of("deleted", true, "id", id.toString(), "cue", "Ruleset deleted");
    }

    public Map<String, Object> validate(Map<String, Object> body) {
        List<String> configs = body == null ? List.of() : parseConfigs(body.get("configs"));
        String inline = body == null ? null : str(body, "inlineYaml");
        List<String> issues = new ArrayList<>();
        if (configs.isEmpty() && (inline == null || inline.isBlank())) {
            issues.add("configs or inlineYaml required");
        }
        for (String c : configs) {
            if (c == null || c.isBlank()) {
                issues.add("empty config entry");
                continue;
            }
            if (!(c.equals("auto") || c.startsWith("p/") || c.startsWith("r/")
                    || c.endsWith(".yml") || c.endsWith(".yaml") || c.startsWith("/")
                    || c.startsWith("./") || c.equals("inline"))) {
                // warn-level only — Semgrep may still resolve registry IDs
                if (!c.contains("/") && !c.contains(".")) {
                    issues.add("unusual config id: " + c + " (expected auto|p/*|r/*|path)");
                }
            }
        }
        if (inline != null && !inline.isBlank() && !inline.contains("rules:")) {
            issues.add("inlineYaml should typically contain a rules: key");
        }
        List<String> resolved = new ArrayList<>(configs);
        if (inline != null && !inline.isBlank() && !resolved.contains("inline")) {
            resolved.add("inline");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", issues.isEmpty());
        out.put("resolvedConfigs", resolved);
        out.put("issues", issues);
        out.put("cue", "Ruleset validate (dry) — does not call Semgrep Registry");
        return out;
    }

    public Map<String, Object> listBindings(UUID applicationId) {
        if (applicationId == null) throw new IllegalArgumentException("applicationId required");
        ensureBundled();
        List<Map<String, Object>> bindings = new ArrayList<>();
        for (SemgrepRulesetBindingEntity b : bindingRepository
                .findByApplicationIdOrderByPriorityAscCreatedAtAsc(applicationId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", b.getId().toString());
            row.put("rulesetId", b.getRulesetId().toString());
            row.put("priority", b.getPriority());
            row.put("enabled", b.isEnabled());
            rulesetRepository.findById(b.getRulesetId()).ifPresent(rs -> {
                row.put("name", rs.getName());
                row.put("configs", parseConfigs(rs.getConfigsJson()));
            });
            bindings.add(row);
        }
        Map<String, Object> resolved = resolve(Map.of("applicationId", applicationId.toString()), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("count", bindings.size());
        out.put("bindings", bindings);
        out.put("resolved", resolved);
        out.put("cue", "Application Semgrep ruleset bindings");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID applicationId, Map<String, Object> body,
                                    UUID tenantId, String actor) {
        if (applicationId == null) throw new IllegalArgumentException("applicationId required");
        if (!applicationRepository.existsById(applicationId)) {
            throw new IllegalArgumentException("Application not found");
        }
        ensureBundled();
        List<UUID> rulesetIds = parseUuidList(body == null ? null : body.get("rulesetIds"));
        String mode = body == null || body.get("mode") == null
                ? "REPLACE" : String.valueOf(body.get("mode")).trim().toUpperCase(Locale.ROOT);
        if ("REPLACE".equals(mode)) {
            bindingRepository.deleteByApplicationId(applicationId);
        }
        int priority = 10;
        List<Map<String, Object>> created = new ArrayList<>();
        for (UUID rid : rulesetIds) {
            SemgrepRulesetEntity rs = require(rid);
            SemgrepRulesetBindingEntity b = new SemgrepRulesetBindingEntity();
            b.setId(UUID.randomUUID());
            b.setTenantId(tenantId);
            b.setApplicationId(applicationId);
            b.setRulesetId(rs.getId());
            b.setPriority(priority);
            priority += 10;
            b.setEnabled(true);
            b.setCreatedAt(Instant.now());
            b.setCreatedBy(actor);
            bindingRepository.save(b);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("bindingId", b.getId().toString());
            row.put("rulesetId", rs.getId().toString());
            row.put("name", rs.getName());
            row.put("priority", b.getPriority());
            created.add(row);
        }
        auditService.record("SEMGREP_RULESET_BOUND", actor, "Application", applicationId.toString(),
                "rulesets=" + rulesetIds.size(), tenantId);
        Map<String, Object> out = listBindings(applicationId);
        out.put("bound", created);
        out.put("mode", mode);
        out.put("cue", "Rulesets bound to application");
        return out;
    }

    public Map<String, Object> preview(UUID applicationId, Map<String, Object> body) {
        Map<String, Object> req = new LinkedHashMap<>();
        if (body != null) req.putAll(body);
        req.put("applicationId", applicationId.toString());
        Map<String, Object> resolved = resolve(req, null);
        resolved.put("cue", "Application ruleset preview (dry resolve)");
        return resolved;
    }

    /**
     * Resolve Semgrep --config list.
     * Precedence: explicit configs/semgrepConfig → application bindings → fallback auto.
     */
    public Map<String, Object> resolve(Map<String, Object> body, UUID tenantId) {
        ensureBundled();
        String source = "fallback";
        List<String> configs = new ArrayList<>();
        List<Path> tempFiles = new ArrayList<>();
        String fallback = body != null && body.get("fallback") != null
                ? String.valueOf(body.get("fallback")) : "auto";

        if (body != null) {
            List<String> explicit = parseConfigs(body.get("configs"));
            if (explicit.isEmpty() && body.get("semgrepConfig") != null) {
                explicit = parseConfigs(body.get("semgrepConfig"));
            }
            if (!explicit.isEmpty()) {
                configs.addAll(explicit);
                source = "options";
            }
            String inline = str(body, "inlineYaml");
            if (inline != null && !inline.isBlank()) {
                try {
                    Path tmp = Files.createTempFile("vulnscan-semgrep-", ".yml");
                    Files.writeString(tmp, inline, StandardCharsets.UTF_8);
                    tempFiles.add(tmp);
                    configs.add(tmp.toAbsolutePath().toString());
                    if ("fallback".equals(source)) source = "inline";
                } catch (Exception e) {
                    // ignore write failure — validate path elsewhere
                }
            }
        }

        if (configs.isEmpty() && body != null && body.get("applicationId") != null) {
            try {
                UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
                for (SemgrepRulesetBindingEntity b : bindingRepository
                        .findByApplicationIdOrderByPriorityAscCreatedAtAsc(appId)) {
                    if (!b.isEnabled()) continue;
                    rulesetRepository.findById(b.getRulesetId()).ifPresent(rs -> {
                        if (!rs.isEnabled()) return;
                        configs.addAll(expandRuleset(rs, tempFiles));
                    });
                }
                if (!configs.isEmpty()) source = "application";
            } catch (Exception ignored) {
            }
        }

        if (configs.isEmpty()) {
            configs.add(fallback == null || fallback.isBlank() ? "auto" : fallback);
            source = "fallback";
        }

        // de-dupe preserving order
        Set<String> seen = new LinkedHashSet<>();
        List<String> deduped = new ArrayList<>();
        for (String c : configs) {
            if (c != null && !c.isBlank() && seen.add(c)) deduped.add(c);
        }

        List<String> args = new ArrayList<>();
        for (String c : deduped) {
            args.add("--config");
            args.add(c);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("configs", deduped);
        out.put("semgrepArgs", args);
        out.put("source", source);
        out.put("tempFiles", tempFiles.stream().map(p -> p.toAbsolutePath().toString()).toList());
        out.put("cue", "Resolved Semgrep configs — source=" + source);
        return out;
    }

    /** Convenience for CodeScanner: resolve from scan options map. */
    public List<String> resolveConfigsForScan(Map<String, String> options) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (options != null) {
            if (options.get("semgrepConfig") != null) body.put("semgrepConfig", options.get("semgrepConfig"));
            if (options.get("configs") != null) body.put("configs", options.get("configs"));
            if (options.get("applicationId") != null) body.put("applicationId", options.get("applicationId"));
            if (options.get("inlineYaml") != null) body.put("inlineYaml", options.get("inlineYaml"));
            if (options.get("fallback") != null) body.put("fallback", options.get("fallback"));
        }
        @SuppressWarnings("unchecked")
        List<String> configs = (List<String>) resolve(body, null).get("configs");
        return configs == null || configs.isEmpty() ? List.of("auto") : configs;
    }

    @Transactional
    protected void ensureBundled() {
        if (rulesetRepository.countByBundledTrue() > 0) return;
        Instant now = Instant.now();
        for (Map<String, String> b : BUNDLED) {
            SemgrepRulesetEntity e = new SemgrepRulesetEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(null);
            e.setName(b.get("name"));
            e.setDescription(b.get("description"));
            e.setKind("SEMGREP");
            e.setConfigsJson(writeJson(List.of(b.get("configs"))));
            e.setBundled(true);
            e.setEnabled(true);
            e.setSource("BUNDLED");
            e.setCreatedAt(now);
            e.setUpdatedAt(now);
            e.setCreatedBy("system");
            rulesetRepository.save(e);
        }
    }

    private List<String> expandRuleset(SemgrepRulesetEntity rs, List<Path> tempFiles) {
        List<String> out = new ArrayList<>();
        for (String c : parseConfigs(rs.getConfigsJson())) {
            if ("inline".equals(c) && rs.getInlineYaml() != null && !rs.getInlineYaml().isBlank()) {
                try {
                    Path tmp = Files.createTempFile("vulnscan-semgrep-", ".yml");
                    Files.writeString(tmp, rs.getInlineYaml(), StandardCharsets.UTF_8);
                    tempFiles.add(tmp);
                    out.add(tmp.toAbsolutePath().toString());
                } catch (Exception ignored) {
                }
            } else if (!"inline".equals(c)) {
                out.add(c);
            }
        }
        if (out.isEmpty() && rs.getInlineYaml() != null && !rs.getInlineYaml().isBlank()) {
            try {
                Path tmp = Files.createTempFile("vulnscan-semgrep-", ".yml");
                Files.writeString(tmp, rs.getInlineYaml(), StandardCharsets.UTF_8);
                tempFiles.add(tmp);
                out.add(tmp.toAbsolutePath().toString());
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private SemgrepRulesetEntity require(UUID id) {
        return rulesetRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Ruleset not found"));
    }

    private Map<String, Object> toView(SemgrepRulesetEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("kind", e.getKind());
        m.put("configs", parseConfigs(e.getConfigsJson()));
        m.put("inlineYaml", e.getInlineYaml());
        m.put("languages", parseConfigs(e.getLanguagesJson()));
        m.put("bundled", e.isBundled());
        m.put("enabled", e.isEnabled());
        m.put("externalId", e.getExternalId());
        m.put("source", e.getSource());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }

    private List<String> parseConfigs(Object raw) {
        if (raw == null) return List.of();
        if (raw instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) out.add(String.valueOf(o).trim());
            }
            return out;
        }
        String s = String.valueOf(raw).trim();
        if (s.isBlank() || "null".equalsIgnoreCase(s)) return List.of();
        if (s.startsWith("[")) {
            try {
                return mapper.readValue(s, new TypeReference<List<String>>() {});
            } catch (Exception ignored) {
            }
        }
        String[] parts = s.split("[,\\s]+");
        List<String> out = new ArrayList<>();
        for (String p : parts) {
            if (!p.isBlank()) out.add(p.trim());
        }
        return out;
    }

    private List<String> parseStringList(Object raw) {
        return parseConfigs(raw);
    }

    private List<UUID> parseUuidList(Object raw) {
        List<UUID> out = new ArrayList<>();
        if (raw instanceof List<?> list) {
            for (Object o : list) {
                try {
                    out.add(UUID.fromString(String.valueOf(o)));
                } catch (Exception ignored) {
                }
            }
            return out;
        }
        if (raw != null) {
            for (String p : String.valueOf(raw).split("[,\\s]+")) {
                try {
                    if (!p.isBlank()) out.add(UUID.fromString(p.trim()));
                } catch (Exception ignored) {
                }
            }
        }
        return out;
    }

    private String writeJson(List<String> values) {
        try {
            return mapper.writeValueAsString(values == null ? List.of() : values);
        } catch (Exception e) {
            return "[]";
        }
    }

    private static String normalizeKind(String raw) {
        if (raw == null || raw.isBlank()) return "SEMGREP";
        String k = raw.trim().toUpperCase(Locale.ROOT);
        return "BUILTIN_PACK".equals(k) ? "BUILTIN_PACK" : "SEMGREP";
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }
}
