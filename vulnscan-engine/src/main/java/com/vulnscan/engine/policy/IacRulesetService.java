package com.vulnscan.engine.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.IacRulesetBindingEntity;
import com.vulnscan.core.entity.IacRulesetEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.IacRulesetBindingRepository;
import com.vulnscan.core.repository.IacRulesetRepository;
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
 * Wave 71 — Trivy/Checkov IaC ruleset registry lite.
 * Catalog + app bindings + resolve into Checkov/Trivy CLI args (not Bridgecrew/Prisma SaaS).
 */
@Service
public class IacRulesetService {

    private static final Set<String> FRAMEWORKS = Set.of(
            "terraform", "cloudformation", "kubernetes", "dockerfile", "helm",
            "arm", "bicep", "serverless", "ansible", "github_actions", "gitlab_ci",
            "bitbucket_pipelines", "circleci_pipelines", "argo_workflows", "kustomize"
    );

    private static final List<Map<String, String>> BUNDLED = List.of(
            Map.of("name", "terraform-cis", "description", "Terraform CIS-oriented pack",
                    "engine", "BOTH", "frameworks", "terraform", "severity", "MEDIUM"),
            Map.of("name", "kubernetes-cis", "description", "Kubernetes CIS-oriented pack",
                    "engine", "BOTH", "frameworks", "kubernetes", "severity", "MEDIUM"),
            Map.of("name", "cloudformation-cis", "description", "CloudFormation CIS-oriented pack",
                    "engine", "BOTH", "frameworks", "cloudformation", "severity", "MEDIUM"),
            Map.of("name", "dockerfile-cis", "description", "Dockerfile CIS-oriented pack",
                    "engine", "BOTH", "frameworks", "dockerfile", "severity", "MEDIUM"),
            Map.of("name", "secrets-iac", "description", "Secrets / credential exposure checks",
                    "engine", "CHECKOV", "frameworks", "terraform,cloudformation,kubernetes,dockerfile",
                    "checks", "CKV_SECRET_6,CKV_AWS_41,CKV_AZURE_35", "severity", "HIGH"),
            Map.of("name", "medium-and-above", "description", "Severity floor MEDIUM (soft-fail lower)",
                    "engine", "BOTH", "frameworks", "", "severity", "MEDIUM", "softFail", "true")
    );

    private final IacRulesetRepository rulesetRepository;
    private final IacRulesetBindingRepository bindingRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public IacRulesetService(IacRulesetRepository rulesetRepository,
                             IacRulesetBindingRepository bindingRepository,
                             ApplicationRepository applicationRepository,
                             AuditService auditService) {
        this.rulesetRepository = rulesetRepository;
        this.bindingRepository = bindingRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> list(UUID tenantId, String engine, Boolean enabled) {
        ensureBundled();
        List<IacRulesetEntity> rows = tenantId == null
                ? rulesetRepository.findAll()
                : rulesetRepository.findByTenantIdOrTenantIdIsNullOrderByNameAsc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<Map<String, Object>> bundled = new ArrayList<>();
        for (IacRulesetEntity e : rows) {
            if (engine != null && !engine.isBlank() && !engine.equalsIgnoreCase(e.getEngine())) continue;
            if (enabled != null && e.isEnabled() != enabled) continue;
            Map<String, Object> v = toView(e);
            items.add(v);
            if (e.isBundled()) bundled.add(v);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("rulesets", items);
        out.put("bundled", bundled);
        out.put("cue", "Trivy/Checkov IaC ruleset registry — not Bridgecrew / Prisma Cloud SaaS");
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
        List<String> frameworks = parseStringList(body.get("frameworks"));
        List<String> checks = parseStringList(body.get("checks"));
        List<String> skip = parseStringList(body.get("skipChecks"));
        List<String> policies = parseStringList(body.get("policyPaths"));
        String inline = str(body, "inlinePolicy");
        String severity = normalizeSeverity(str(body, "severity"));
        if (frameworks.isEmpty() && checks.isEmpty() && skip.isEmpty()
                && policies.isEmpty() && (inline == null || inline.isBlank())
                && severity == null) {
            throw new IllegalArgumentException(
                    "frameworks, checks, skipChecks, severity, policyPaths, or inlinePolicy required");
        }
        IacRulesetEntity e = new IacRulesetEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setDescription(str(body, "description"));
        e.setEngine(normalizeEngine(str(body, "engine")));
        e.setFrameworksJson(writeJson(frameworks));
        e.setChecksJson(writeJson(checks));
        e.setSkipChecksJson(writeJson(skip));
        e.setSeverity(severity);
        e.setPolicyPathsJson(writeJson(policies));
        e.setInlinePolicy(inline);
        e.setSoftFail(body.get("softFail") != null
                && Boolean.parseBoolean(String.valueOf(body.get("softFail"))));
        e.setBundled(false);
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        rulesetRepository.save(e);
        auditService.record("IAC_RULESET_CREATED", actor, "IacRuleset", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "IaC ruleset created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        IacRulesetEntity e = require(id);
        if (e.isBundled()) {
            if (body != null && body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            } else {
                throw new IllegalArgumentException("Bundled rulesets only support enabled toggle");
            }
        } else if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("description") != null) e.setDescription(String.valueOf(body.get("description")));
            if (body.get("engine") != null) e.setEngine(normalizeEngine(String.valueOf(body.get("engine"))));
            if (body.get("frameworks") != null) e.setFrameworksJson(writeJson(parseStringList(body.get("frameworks"))));
            if (body.get("checks") != null) e.setChecksJson(writeJson(parseStringList(body.get("checks"))));
            if (body.get("skipChecks") != null) e.setSkipChecksJson(writeJson(parseStringList(body.get("skipChecks"))));
            if (body.get("severity") != null) e.setSeverity(normalizeSeverity(String.valueOf(body.get("severity"))));
            if (body.get("policyPaths") != null) e.setPolicyPathsJson(writeJson(parseStringList(body.get("policyPaths"))));
            if (body.get("inlinePolicy") != null) e.setInlinePolicy(String.valueOf(body.get("inlinePolicy")));
            if (body.get("softFail") != null) e.setSoftFail(Boolean.parseBoolean(String.valueOf(body.get("softFail"))));
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        }
        e.setUpdatedAt(Instant.now());
        rulesetRepository.save(e);
        auditService.record("IAC_RULESET_UPDATED", actor, "IacRuleset", id.toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "IaC ruleset updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor, UUID tenantId) {
        IacRulesetEntity e = require(id);
        if (e.isBundled()) {
            e.setEnabled(false);
            e.setUpdatedAt(Instant.now());
            rulesetRepository.save(e);
            return Map.of("deleted", false, "disabled", true, "id", id.toString(),
                    "cue", "Bundled ruleset soft-disabled");
        }
        rulesetRepository.delete(e);
        auditService.record("IAC_RULESET_DELETED", actor, "IacRuleset", id.toString(),
                e.getName(), tenantId);
        return Map.of("deleted", true, "id", id.toString(), "cue", "IaC ruleset deleted");
    }

    public Map<String, Object> validate(Map<String, Object> body) {
        List<String> frameworks = body == null ? List.of() : parseStringList(body.get("frameworks"));
        List<String> checks = body == null ? List.of() : parseStringList(body.get("checks"));
        List<String> skip = body == null ? List.of() : parseStringList(body.get("skipChecks"));
        List<String> policies = body == null ? List.of() : parseStringList(body.get("policyPaths"));
        String inline = body == null ? null : str(body, "inlinePolicy");
        String severity = body == null ? null : normalizeSeverity(str(body, "severity"));
        String engine = body == null ? "BOTH" : normalizeEngine(str(body, "engine"));
        List<String> issues = new ArrayList<>();
        if (frameworks.isEmpty() && checks.isEmpty() && skip.isEmpty()
                && policies.isEmpty() && (inline == null || inline.isBlank()) && severity == null) {
            issues.add("frameworks, checks, skipChecks, severity, policyPaths, or inlinePolicy required");
        }
        for (String f : frameworks) {
            if (!FRAMEWORKS.contains(f.toLowerCase(Locale.ROOT))) {
                issues.add("unusual framework: " + f + " (Checkov may still accept it)");
            }
        }
        for (String c : checks) {
            if (c == null || c.isBlank()) issues.add("empty check entry");
        }
        Map<String, Object> resolved = resolve(body == null ? Map.of() : body, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", issues.isEmpty());
        out.put("engine", engine);
        out.put("issues", issues);
        out.put("checkovArgs", resolved.get("checkovArgs"));
        out.put("trivyArgs", resolved.get("trivyArgs"));
        out.put("cue", "IaC ruleset validate (dry) — does not call Checkov/Trivy registry");
        return out;
    }

    public Map<String, Object> listBindings(UUID applicationId) {
        if (applicationId == null) throw new IllegalArgumentException("applicationId required");
        ensureBundled();
        List<Map<String, Object>> bindings = new ArrayList<>();
        for (IacRulesetBindingEntity b : bindingRepository
                .findByApplicationIdOrderByPriorityAscCreatedAtAsc(applicationId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", b.getId().toString());
            row.put("rulesetId", b.getRulesetId().toString());
            row.put("priority", b.getPriority());
            row.put("enabled", b.isEnabled());
            rulesetRepository.findById(b.getRulesetId()).ifPresent(rs -> {
                row.put("name", rs.getName());
                row.put("engine", rs.getEngine());
                row.put("frameworks", parseStringList(rs.getFrameworksJson()));
            });
            bindings.add(row);
        }
        Map<String, Object> resolved = resolve(Map.of("applicationId", applicationId.toString()), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("count", bindings.size());
        out.put("bindings", bindings);
        out.put("resolved", resolved);
        out.put("cue", "Application IaC ruleset bindings");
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
            IacRulesetEntity rs = require(rid);
            IacRulesetBindingEntity b = new IacRulesetBindingEntity();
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
        auditService.record("IAC_RULESET_BOUND", actor, "Application", applicationId.toString(),
                "rulesets=" + rulesetIds.size(), tenantId);
        Map<String, Object> out = listBindings(applicationId);
        out.put("bound", created);
        out.put("mode", mode);
        out.put("cue", "IaC rulesets bound to application");
        return out;
    }

    public Map<String, Object> preview(UUID applicationId, Map<String, Object> body) {
        Map<String, Object> req = new LinkedHashMap<>();
        if (body != null) req.putAll(body);
        req.put("applicationId", applicationId.toString());
        Map<String, Object> resolved = resolve(req, null);
        resolved.put("cue", "Application IaC ruleset preview (dry resolve)");
        return resolved;
    }

    /**
     * Resolve Checkov/Trivy args.
     * Precedence: explicit options → application bindings → empty (tool defaults).
     */
    public Map<String, Object> resolve(Map<String, Object> body, UUID tenantId) {
        ensureBundled();
        String source = "fallback";
        List<String> frameworks = new ArrayList<>();
        List<String> checks = new ArrayList<>();
        List<String> skipChecks = new ArrayList<>();
        List<String> policyPaths = new ArrayList<>();
        List<Path> tempDirs = new ArrayList<>();
        String severity = null;
        boolean softFail = false;
        String engine = "BOTH";

        if (body != null) {
            List<String> ef = parseStringList(body.get("frameworks"));
            List<String> ec = parseStringList(body.get("checks"));
            List<String> es = parseStringList(body.get("skipChecks"));
            List<String> ep = parseStringList(body.get("policyPaths"));
            String sev = normalizeSeverity(str(body, "severity"));
            String eng = str(body, "engine");
            boolean hasExplicit = !ef.isEmpty() || !ec.isEmpty() || !es.isEmpty() || !ep.isEmpty()
                    || sev != null || str(body, "inlinePolicy") != null
                    || (body.get("softFail") != null);
            if (hasExplicit) {
                frameworks.addAll(ef);
                checks.addAll(ec);
                skipChecks.addAll(es);
                policyPaths.addAll(ep);
                severity = sev;
                if (eng != null) engine = normalizeEngine(eng);
                if (body.get("softFail") != null) {
                    softFail = Boolean.parseBoolean(String.valueOf(body.get("softFail")));
                }
                String inline = str(body, "inlinePolicy");
                if (inline != null && !inline.isBlank()) {
                    Path dir = writeInlinePolicy(inline, tempDirs);
                    if (dir != null) policyPaths.add(dir.toAbsolutePath().toString());
                }
                source = "options";
            }
        }

        if ("fallback".equals(source) && body != null && body.get("applicationId") != null) {
            try {
                UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
                String mergedEngine = null;
                for (IacRulesetBindingEntity b : bindingRepository
                        .findByApplicationIdOrderByPriorityAscCreatedAtAsc(appId)) {
                    if (!b.isEnabled()) continue;
                    IacRulesetEntity rs = rulesetRepository.findById(b.getRulesetId()).orElse(null);
                    if (rs == null || !rs.isEnabled()) continue;
                    mergeRuleset(rs, frameworks, checks, skipChecks, policyPaths, tempDirs);
                    if (rs.getSeverity() != null && !rs.getSeverity().isBlank()) {
                        severity = rs.getSeverity();
                    }
                    if (rs.isSoftFail()) softFail = true;
                    mergedEngine = mergeEngine(mergedEngine, rs.getEngine());
                }
                if (!frameworks.isEmpty() || !checks.isEmpty() || !skipChecks.isEmpty()
                        || !policyPaths.isEmpty() || severity != null) {
                    source = "application";
                    if (mergedEngine != null) engine = mergedEngine;
                }
            } catch (Exception ignored) {
            }
        }

        // de-dupe
        frameworks = dedupe(frameworks);
        checks = dedupe(checks);
        skipChecks = dedupe(skipChecks);
        policyPaths = dedupe(policyPaths);

        List<String> checkovArgs = buildCheckovArgs(frameworks, checks, skipChecks, policyPaths, severity, softFail);
        List<String> trivyArgs = buildTrivyArgs(severity, policyPaths, skipChecks);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("frameworks", frameworks);
        out.put("checks", checks);
        out.put("skipChecks", skipChecks);
        out.put("severity", severity);
        out.put("softFail", softFail);
        out.put("policyPaths", policyPaths);
        out.put("engine", engine);
        out.put("checkovArgs", checkovArgs);
        out.put("trivyArgs", trivyArgs);
        out.put("source", source);
        out.put("tempDirs", tempDirs.stream().map(p -> p.toAbsolutePath().toString()).toList());
        out.put("cue", "Resolved IaC engine args — source=" + source);
        return out;
    }

    /** Convenience for IacScanner: resolve from scan options map. */
    @SuppressWarnings("unchecked")
    public Map<String, Object> resolveForScan(Map<String, String> options) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (options != null) {
            copyOpt(options, body, "frameworks");
            copyOpt(options, body, "checks");
            copyOpt(options, body, "skipChecks");
            copyOpt(options, body, "severity");
            copyOpt(options, body, "policyPaths");
            copyOpt(options, body, "inlinePolicy");
            copyOpt(options, body, "engine");
            copyOpt(options, body, "softFail");
            copyOpt(options, body, "applicationId");
            // aliases
            if (options.get("checkovFramework") != null) body.put("frameworks", options.get("checkovFramework"));
            if (options.get("checkovCheck") != null) body.put("checks", options.get("checkovCheck"));
            if (options.get("iacSeverity") != null) body.put("severity", options.get("iacSeverity"));
        }
        return resolve(body, null);
    }

    public List<String> checkovArgsForScan(Map<String, String> options) {
        Object args = resolveForScan(options).get("checkovArgs");
        if (args instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) if (o != null) out.add(String.valueOf(o));
            return out;
        }
        return List.of();
    }

    public List<String> trivyArgsForScan(Map<String, String> options) {
        Object args = resolveForScan(options).get("trivyArgs");
        if (args instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) if (o != null) out.add(String.valueOf(o));
            return out;
        }
        return List.of();
    }

    @Transactional
    protected void ensureBundled() {
        if (rulesetRepository.countByBundledTrue() > 0) return;
        Instant now = Instant.now();
        for (Map<String, String> b : BUNDLED) {
            IacRulesetEntity e = new IacRulesetEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(null);
            e.setName(b.get("name"));
            e.setDescription(b.get("description"));
            e.setEngine(normalizeEngine(b.get("engine")));
            e.setFrameworksJson(writeJson(parseStringList(b.get("frameworks"))));
            e.setChecksJson(writeJson(parseStringList(b.get("checks"))));
            e.setSkipChecksJson("[]");
            e.setSeverity(normalizeSeverity(b.get("severity")));
            e.setPolicyPathsJson("[]");
            e.setSoftFail("true".equalsIgnoreCase(b.get("softFail")));
            e.setBundled(true);
            e.setEnabled(true);
            e.setCreatedAt(now);
            e.setUpdatedAt(now);
            e.setCreatedBy("system");
            rulesetRepository.save(e);
        }
    }

    private void mergeRuleset(IacRulesetEntity rs,
                              List<String> frameworks, List<String> checks,
                              List<String> skipChecks, List<String> policyPaths,
                              List<Path> tempDirs) {
        frameworks.addAll(parseStringList(rs.getFrameworksJson()));
        checks.addAll(parseStringList(rs.getChecksJson()));
        skipChecks.addAll(parseStringList(rs.getSkipChecksJson()));
        policyPaths.addAll(parseStringList(rs.getPolicyPathsJson()));
        if (rs.getInlinePolicy() != null && !rs.getInlinePolicy().isBlank()) {
            Path dir = writeInlinePolicy(rs.getInlinePolicy(), tempDirs);
            if (dir != null) policyPaths.add(dir.toAbsolutePath().toString());
        }
    }

    private Path writeInlinePolicy(String inline, List<Path> tempDirs) {
        try {
            Path dir = Files.createTempDirectory("vulnscan-iac-policy-");
            Path file = dir.resolve("custom_policy.yaml");
            Files.writeString(file, inline, StandardCharsets.UTF_8);
            tempDirs.add(dir);
            return dir;
        } catch (Exception e) {
            return null;
        }
    }

    private static List<String> buildCheckovArgs(List<String> frameworks, List<String> checks,
                                                 List<String> skipChecks, List<String> policyPaths,
                                                 String severity, boolean softFail) {
        List<String> args = new ArrayList<>();
        if (!frameworks.isEmpty()) {
            args.add("--framework");
            args.add(String.join(",", frameworks));
        }
        if (!checks.isEmpty()) {
            args.add("--check");
            args.add(String.join(",", checks));
        }
        if (!skipChecks.isEmpty()) {
            args.add("--skip-check");
            args.add(String.join(",", skipChecks));
        }
        for (String p : policyPaths) {
            args.add("--external-checks-dir");
            args.add(p);
        }
        if (softFail && severity != null) {
            args.add("--soft-fail-on");
            args.add(severity.toUpperCase(Locale.ROOT));
        } else if (softFail) {
            args.add("--soft-fail");
        }
        return args;
    }

    private static List<String> buildTrivyArgs(String severity, List<String> policyPaths,
                                               List<String> skipChecks) {
        List<String> args = new ArrayList<>();
        if (severity != null && !severity.isBlank()) {
            args.add("--severity");
            args.add(severity.toUpperCase(Locale.ROOT));
        }
        for (String p : policyPaths) {
            args.add("--policy");
            args.add(p);
        }
        // Trivy config does not take Checkov check IDs; skipChecks ignored for Trivy
        if (skipChecks != null && !skipChecks.isEmpty()) {
            // reserved for future --skip-policy IDs
        }
        return args;
    }

    private static String mergeEngine(String a, String b) {
        String nb = normalizeEngine(b);
        if (a == null) return nb;
        if (a.equals(nb)) return a;
        return "BOTH";
    }

    private IacRulesetEntity require(UUID id) {
        return rulesetRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("IaC ruleset not found"));
    }

    private Map<String, Object> toView(IacRulesetEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("engine", e.getEngine());
        m.put("frameworks", parseStringList(e.getFrameworksJson()));
        m.put("checks", parseStringList(e.getChecksJson()));
        m.put("skipChecks", parseStringList(e.getSkipChecksJson()));
        m.put("severity", e.getSeverity());
        m.put("policyPaths", parseStringList(e.getPolicyPathsJson()));
        m.put("inlinePolicy", e.getInlinePolicy());
        m.put("softFail", e.isSoftFail());
        m.put("bundled", e.isBundled());
        m.put("enabled", e.isEnabled());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }

    private List<String> parseStringList(Object raw) {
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

    private static List<String> dedupe(List<String> in) {
        Set<String> seen = new LinkedHashSet<>();
        List<String> out = new ArrayList<>();
        for (String c : in) {
            if (c != null && !c.isBlank() && seen.add(c)) out.add(c);
        }
        return out;
    }

    private static String normalizeEngine(String raw) {
        if (raw == null || raw.isBlank()) return "BOTH";
        String k = raw.trim().toUpperCase(Locale.ROOT);
        return switch (k) {
            case "CHECKOV", "CKV" -> "CHECKOV";
            case "TRIVY", "TRIVY_CONFIG", "TRIVY-CONFIG" -> "TRIVY";
            default -> "BOTH";
        };
    }

    private static String normalizeSeverity(String raw) {
        if (raw == null || raw.isBlank() || "null".equalsIgnoreCase(raw)) return null;
        String s = raw.trim().toUpperCase(Locale.ROOT);
        return switch (s) {
            case "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "INFO" -> s;
            default -> s;
        };
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static void copyOpt(Map<String, String> options, Map<String, Object> body, String key) {
        if (options.get(key) != null) body.put(key, options.get(key));
    }
}
