package com.vulnscan.engine.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.ZapPolicyBindingEntity;
import com.vulnscan.core.entity.ZapPolicyEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ZapPolicyBindingRepository;
import com.vulnscan.core.repository.ZapPolicyRepository;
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
 * Wave 75 — OWASP ZAP policy / scan context registry lite.
 * Catalog + app bindings + resolve into zap-baseline / zap.sh args (not ZAP Hub SaaS).
 */
@Service
public class ZapPolicyService {

    private static final Set<String> MODES = Set.of("BASELINE", "FULL", "API");
    private static final Set<String> THRESHOLDS = Set.of("OFF", "INFO", "LOW", "MEDIUM", "HIGH");
    private static final Set<String> STRENGTHS = Set.of("LOW", "MEDIUM", "HIGH", "INSANE");

    private static final List<Map<String, String>> BUNDLED = List.of(
            Map.of("name", "baseline-quick", "description", "ZAP baseline, 5 min, MEDIUM fail level",
                    "scanMode", "BASELINE", "maxDurationMin", "5", "alertThreshold", "MEDIUM"),
            Map.of("name", "baseline-ajax", "description", "Baseline + AJAX spider",
                    "scanMode", "BASELINE", "ajaxSpider", "true", "maxDurationMin", "10",
                    "alertThreshold", "MEDIUM"),
            Map.of("name", "api-openapi", "description", "API-oriented baseline (OpenAPI context cue)",
                    "scanMode", "API", "maxDurationMin", "10", "alertThreshold", "MEDIUM"),
            Map.of("name", "full-active", "description", "Full active scan cue (HIGH strength)",
                    "scanMode", "FULL", "maxDurationMin", "30", "alertThreshold", "LOW",
                    "strength", "HIGH"),
            Map.of("name", "ci-strict", "description", "CI-strict — fail on WARN, LOW threshold",
                    "scanMode", "BASELINE", "maxDurationMin", "8", "alertThreshold", "LOW",
                    "failOnWarn", "true"),
            Map.of("name", "passive-lean", "description", "Lean passive baseline (HIGH fail level)",
                    "scanMode", "BASELINE", "maxDurationMin", "3", "alertThreshold", "HIGH")
    );

    private final ZapPolicyRepository policyRepository;
    private final ZapPolicyBindingRepository bindingRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public ZapPolicyService(ZapPolicyRepository policyRepository,
                            ZapPolicyBindingRepository bindingRepository,
                            ApplicationRepository applicationRepository,
                            AuditService auditService) {
        this.policyRepository = policyRepository;
        this.bindingRepository = bindingRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> list(UUID tenantId, String scanMode, Boolean enabled) {
        ensureBundled();
        List<ZapPolicyEntity> rows = tenantId == null
                ? policyRepository.findAll()
                : policyRepository.findByTenantIdOrTenantIdIsNullOrderByNameAsc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<Map<String, Object>> bundled = new ArrayList<>();
        for (ZapPolicyEntity e : rows) {
            if (scanMode != null && !scanMode.isBlank() && !scanMode.equalsIgnoreCase(e.getScanMode())) continue;
            if (enabled != null && e.isEnabled() != enabled) continue;
            Map<String, Object> v = toView(e);
            items.add(v);
            if (e.isBundled()) bundled.add(v);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("policies", items);
        out.put("bundled", bundled);
        out.put("cue", "OWASP ZAP policy registry — not ZAP Hub / Automation Framework SaaS");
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
        ZapPolicyEntity e = new ZapPolicyEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setDescription(str(body, "description"));
        e.setScanMode(normalizeMode(str(body, "scanMode")));
        e.setAjaxSpider(bool(body, "ajaxSpider", false));
        e.setMaxDurationMin(parseInt(body.get("maxDurationMin")));
        e.setAlertThreshold(normalizeThreshold(str(body, "alertThreshold")));
        e.setStrength(normalizeStrength(str(body, "strength")));
        e.setIncludePathsJson(writeJson(parseStringList(body.get("includePaths"))));
        e.setExcludePathsJson(writeJson(parseStringList(body.get("excludePaths"))));
        e.setFailOnWarn(bool(body, "failOnWarn", false));
        e.setConfigFile(str(body, "configFile"));
        e.setContextFile(str(body, "contextFile"));
        e.setInlineConfig(str(body, "inlineConfig"));
        e.setZapOptions(str(body, "zapOptions"));
        e.setBundled(false);
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        policyRepository.save(e);
        auditService.record("ZAP_POLICY_CREATED", actor, "ZapPolicy", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "ZAP policy created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        ZapPolicyEntity e = require(id);
        if (e.isBundled()) {
            if (body != null && body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            } else {
                throw new IllegalArgumentException("Bundled policies only support enabled toggle");
            }
        } else if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("description") != null) e.setDescription(String.valueOf(body.get("description")));
            if (body.get("scanMode") != null) e.setScanMode(normalizeMode(String.valueOf(body.get("scanMode"))));
            if (body.get("ajaxSpider") != null) e.setAjaxSpider(bool(body, "ajaxSpider", false));
            if (body.get("maxDurationMin") != null) e.setMaxDurationMin(parseInt(body.get("maxDurationMin")));
            if (body.get("alertThreshold") != null) {
                e.setAlertThreshold(normalizeThreshold(String.valueOf(body.get("alertThreshold"))));
            }
            if (body.get("strength") != null) e.setStrength(normalizeStrength(String.valueOf(body.get("strength"))));
            if (body.get("includePaths") != null) {
                e.setIncludePathsJson(writeJson(parseStringList(body.get("includePaths"))));
            }
            if (body.get("excludePaths") != null) {
                e.setExcludePathsJson(writeJson(parseStringList(body.get("excludePaths"))));
            }
            if (body.get("failOnWarn") != null) e.setFailOnWarn(bool(body, "failOnWarn", false));
            if (body.get("configFile") != null) e.setConfigFile(String.valueOf(body.get("configFile")));
            if (body.get("contextFile") != null) e.setContextFile(String.valueOf(body.get("contextFile")));
            if (body.get("inlineConfig") != null) e.setInlineConfig(String.valueOf(body.get("inlineConfig")));
            if (body.get("zapOptions") != null) e.setZapOptions(String.valueOf(body.get("zapOptions")));
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        }
        e.setUpdatedAt(Instant.now());
        policyRepository.save(e);
        auditService.record("ZAP_POLICY_UPDATED", actor, "ZapPolicy", id.toString(), e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "ZAP policy updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor, UUID tenantId) {
        ZapPolicyEntity e = require(id);
        if (e.isBundled()) {
            e.setEnabled(false);
            e.setUpdatedAt(Instant.now());
            policyRepository.save(e);
            return Map.of("deleted", false, "disabled", true, "id", id.toString(),
                    "cue", "Bundled policy soft-disabled");
        }
        policyRepository.delete(e);
        auditService.record("ZAP_POLICY_DELETED", actor, "ZapPolicy", id.toString(), e.getName(), tenantId);
        return Map.of("deleted", true, "id", id.toString(), "cue", "ZAP policy deleted");
    }

    public Map<String, Object> validate(Map<String, Object> body) {
        List<String> issues = new ArrayList<>();
        if (body == null || body.isEmpty()) {
            issues.add("policy body required");
        } else {
            String mode = str(body, "scanMode");
            if (mode != null && !MODES.contains(mode.toUpperCase(Locale.ROOT))) {
                issues.add("unusual scanMode: " + mode + " (expected BASELINE|FULL|API)");
            }
            String th = str(body, "alertThreshold");
            if (th != null && !THRESHOLDS.contains(th.toUpperCase(Locale.ROOT))) {
                issues.add("unusual alertThreshold: " + th);
            }
        }
        Map<String, Object> resolved = resolve(body == null ? Map.of() : body, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", issues.isEmpty());
        out.put("issues", issues);
        out.put("zapArgs", resolved.get("zapArgs"));
        out.put("cue", "ZAP policy validate (dry) — does not call ZAP Hub");
        return out;
    }

    public Map<String, Object> listBindings(UUID applicationId) {
        if (applicationId == null) throw new IllegalArgumentException("applicationId required");
        ensureBundled();
        List<Map<String, Object>> bindings = new ArrayList<>();
        for (ZapPolicyBindingEntity b : bindingRepository
                .findByApplicationIdOrderByPriorityAscCreatedAtAsc(applicationId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", b.getId().toString());
            row.put("policyId", b.getPolicyId().toString());
            row.put("priority", b.getPriority());
            row.put("enabled", b.isEnabled());
            policyRepository.findById(b.getPolicyId()).ifPresent(p -> {
                row.put("name", p.getName());
                row.put("scanMode", p.getScanMode());
                row.put("alertThreshold", p.getAlertThreshold());
            });
            bindings.add(row);
        }
        Map<String, Object> resolved = resolve(Map.of("applicationId", applicationId.toString()), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("count", bindings.size());
        out.put("bindings", bindings);
        out.put("resolved", resolved);
        out.put("cue", "Application ZAP policy bindings");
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
        List<UUID> ids = parseUuidList(body == null ? null : body.get("policyIds"));
        if (ids.isEmpty() && body != null) ids = parseUuidList(body.get("rulesetIds"));
        String mode = body == null || body.get("mode") == null
                ? "REPLACE" : String.valueOf(body.get("mode")).trim().toUpperCase(Locale.ROOT);
        if ("REPLACE".equals(mode)) {
            bindingRepository.deleteByApplicationId(applicationId);
        }
        int priority = 10;
        List<Map<String, Object>> created = new ArrayList<>();
        for (UUID pid : ids) {
            ZapPolicyEntity p = require(pid);
            ZapPolicyBindingEntity b = new ZapPolicyBindingEntity();
            b.setId(UUID.randomUUID());
            b.setTenantId(tenantId);
            b.setApplicationId(applicationId);
            b.setPolicyId(p.getId());
            b.setPriority(priority);
            priority += 10;
            b.setEnabled(true);
            b.setCreatedAt(Instant.now());
            b.setCreatedBy(actor);
            bindingRepository.save(b);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("bindingId", b.getId().toString());
            row.put("policyId", p.getId().toString());
            row.put("name", p.getName());
            row.put("priority", b.getPriority());
            created.add(row);
        }
        auditService.record("ZAP_POLICY_BOUND", actor, "Application", applicationId.toString(),
                "policies=" + ids.size(), tenantId);
        Map<String, Object> out = listBindings(applicationId);
        out.put("bound", created);
        out.put("mode", mode);
        out.put("cue", "ZAP policies bound to application");
        return out;
    }

    public Map<String, Object> preview(UUID applicationId, Map<String, Object> body) {
        Map<String, Object> req = new LinkedHashMap<>();
        if (body != null) req.putAll(body);
        req.put("applicationId", applicationId.toString());
        Map<String, Object> resolved = resolve(req, null);
        resolved.put("cue", "Application ZAP policy preview (dry resolve)");
        return resolved;
    }

    /**
     * Resolve zap-baseline.py / zap.sh args.
     * Precedence: explicit options → first enabled application binding → baseline defaults.
     */
    public Map<String, Object> resolve(Map<String, Object> body, UUID tenantId) {
        ensureBundled();
        String source = "fallback";
        String scanMode = "BASELINE";
        boolean ajaxSpider = false;
        Integer maxDurationMin = null;
        String alertThreshold = null;
        String strength = null;
        boolean failOnWarn = false;
        String configFile = null;
        String contextFile = null;
        String zapOptions = null;
        List<String> includePaths = new ArrayList<>();
        List<String> excludePaths = new ArrayList<>();
        List<Path> tempFiles = new ArrayList<>();

        if (body != null) {
            boolean hasExplicit = str(body, "scanMode") != null
                    || body.get("ajaxSpider") != null
                    || body.get("maxDurationMin") != null
                    || str(body, "alertThreshold") != null
                    || str(body, "strength") != null
                    || body.get("failOnWarn") != null
                    || str(body, "configFile") != null
                    || str(body, "contextFile") != null
                    || str(body, "inlineConfig") != null
                    || str(body, "zapOptions") != null
                    || !parseStringList(body.get("includePaths")).isEmpty()
                    || !parseStringList(body.get("excludePaths")).isEmpty();
            if (hasExplicit) {
                if (str(body, "scanMode") != null) scanMode = normalizeMode(str(body, "scanMode"));
                if (body.get("ajaxSpider") != null) ajaxSpider = bool(body, "ajaxSpider", false);
                if (body.get("maxDurationMin") != null) maxDurationMin = parseInt(body.get("maxDurationMin"));
                if (str(body, "alertThreshold") != null) {
                    alertThreshold = normalizeThreshold(str(body, "alertThreshold"));
                }
                if (str(body, "strength") != null) strength = normalizeStrength(str(body, "strength"));
                if (body.get("failOnWarn") != null) failOnWarn = bool(body, "failOnWarn", false);
                configFile = str(body, "configFile");
                contextFile = str(body, "contextFile");
                zapOptions = str(body, "zapOptions");
                includePaths.addAll(parseStringList(body.get("includePaths")));
                excludePaths.addAll(parseStringList(body.get("excludePaths")));
                String inline = str(body, "inlineConfig");
                if (inline != null && !inline.isBlank()) {
                    Path f = writeInline(inline, tempFiles);
                    if (f != null) configFile = f.toAbsolutePath().toString();
                }
                source = "options";
            }
        }

        if ("fallback".equals(source) && body != null && body.get("applicationId") != null) {
            try {
                UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
                for (ZapPolicyBindingEntity b : bindingRepository
                        .findByApplicationIdOrderByPriorityAscCreatedAtAsc(appId)) {
                    if (!b.isEnabled()) continue;
                    ZapPolicyEntity p = policyRepository.findById(b.getPolicyId()).orElse(null);
                    if (p == null || !p.isEnabled()) continue;
                    scanMode = p.getScanMode() == null ? "BASELINE" : p.getScanMode();
                    ajaxSpider = p.isAjaxSpider();
                    maxDurationMin = p.getMaxDurationMin();
                    alertThreshold = p.getAlertThreshold();
                    strength = p.getStrength();
                    failOnWarn = p.isFailOnWarn();
                    configFile = p.getConfigFile();
                    contextFile = p.getContextFile();
                    zapOptions = p.getZapOptions();
                    includePaths.addAll(parseStringList(p.getIncludePathsJson()));
                    excludePaths.addAll(parseStringList(p.getExcludePathsJson()));
                    if (p.getInlineConfig() != null && !p.getInlineConfig().isBlank()) {
                        Path f = writeInline(p.getInlineConfig(), tempFiles);
                        if (f != null) configFile = f.toAbsolutePath().toString();
                    }
                    source = "application";
                    break; // highest priority wins for ZAP (single active policy)
                }
            } catch (Exception ignored) {
            }
        }

        if (alertThreshold == null && "fallback".equals(source)) {
            alertThreshold = "MEDIUM";
            maxDurationMin = 5;
        }

        includePaths = dedupe(includePaths);
        excludePaths = dedupe(excludePaths);
        List<String> zapArgs = buildArgs(scanMode, ajaxSpider, maxDurationMin, alertThreshold,
                strength, failOnWarn, configFile, contextFile, zapOptions, includePaths, excludePaths);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scanMode", scanMode);
        out.put("ajaxSpider", ajaxSpider);
        out.put("maxDurationMin", maxDurationMin);
        out.put("alertThreshold", alertThreshold);
        out.put("strength", strength);
        out.put("failOnWarn", failOnWarn);
        out.put("configFile", configFile);
        out.put("contextFile", contextFile);
        out.put("zapOptions", zapOptions);
        out.put("includePaths", includePaths);
        out.put("excludePaths", excludePaths);
        out.put("zapArgs", zapArgs);
        out.put("source", source);
        out.put("tempFiles", tempFiles.stream().map(p -> p.toAbsolutePath().toString()).toList());
        out.put("cue", "Resolved ZAP args — source=" + source);
        return out;
    }

    public List<String> argsForScan(Map<String, String> options) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (options != null) {
            copyOpt(options, body, "scanMode");
            copyOpt(options, body, "ajaxSpider");
            copyOpt(options, body, "maxDurationMin");
            copyOpt(options, body, "alertThreshold");
            copyOpt(options, body, "strength");
            copyOpt(options, body, "failOnWarn");
            copyOpt(options, body, "configFile");
            copyOpt(options, body, "contextFile");
            copyOpt(options, body, "inlineConfig");
            copyOpt(options, body, "zapOptions");
            copyOpt(options, body, "includePaths");
            copyOpt(options, body, "excludePaths");
            copyOpt(options, body, "applicationId");
            if (options.get("zapMode") != null) body.put("scanMode", options.get("zapMode"));
            if (options.get("zapLevel") != null) body.put("alertThreshold", options.get("zapLevel"));
            if (options.get("zapAjax") != null) body.put("ajaxSpider", options.get("zapAjax"));
        }
        Object args = resolve(body, null).get("zapArgs");
        if (args instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) if (o != null) out.add(String.valueOf(o));
            return out;
        }
        return List.of("-m", "5", "-l", "MEDIUM");
    }

    @Transactional
    protected void ensureBundled() {
        if (policyRepository.countByBundledTrue() > 0) return;
        Instant now = Instant.now();
        for (Map<String, String> b : BUNDLED) {
            ZapPolicyEntity e = new ZapPolicyEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(null);
            e.setName(b.get("name"));
            e.setDescription(b.get("description"));
            e.setScanMode(normalizeMode(b.get("scanMode")));
            e.setAjaxSpider("true".equalsIgnoreCase(b.get("ajaxSpider")));
            e.setMaxDurationMin(parseInt(b.get("maxDurationMin")));
            e.setAlertThreshold(normalizeThreshold(b.get("alertThreshold")));
            e.setStrength(normalizeStrength(b.get("strength")));
            e.setFailOnWarn("true".equalsIgnoreCase(b.get("failOnWarn")));
            e.setIncludePathsJson("[]");
            e.setExcludePathsJson("[]");
            e.setBundled(true);
            e.setEnabled(true);
            e.setCreatedAt(now);
            e.setUpdatedAt(now);
            e.setCreatedBy("system");
            policyRepository.save(e);
        }
    }

    private Path writeInline(String inline, List<Path> tempFiles) {
        try {
            Path f = Files.createTempFile("vulnscan-zap-config-", ".txt");
            Files.writeString(f, inline, StandardCharsets.UTF_8);
            tempFiles.add(f);
            return f;
        } catch (Exception e) {
            return null;
        }
    }

    private static List<String> buildArgs(String scanMode, boolean ajaxSpider, Integer maxDurationMin,
                                          String alertThreshold, String strength, boolean failOnWarn,
                                          String configFile, String contextFile, String zapOptions,
                                          List<String> includePaths, List<String> excludePaths) {
        List<String> args = new ArrayList<>();
        if (maxDurationMin != null && maxDurationMin > 0) {
            args.add("-m");
            args.add(String.valueOf(maxDurationMin));
        }
        if (alertThreshold != null && !alertThreshold.isBlank() && !"OFF".equalsIgnoreCase(alertThreshold)) {
            args.add("-l");
            args.add(alertThreshold.toUpperCase(Locale.ROOT));
        }
        if (ajaxSpider) {
            args.add("-j");
        }
        if (!failOnWarn) {
            // zap-baseline: -I = do not return failure on warning
            args.add("-I");
        }
        if (configFile != null && !configFile.isBlank()) {
            args.add("-c");
            args.add(configFile);
        }
        if (contextFile != null && !contextFile.isBlank()) {
            args.add("-n");
            args.add(contextFile);
        }
        if (zapOptions != null && !zapOptions.isBlank()) {
            args.add("-z");
            args.add(zapOptions);
        }
        // include/exclude encoded as zap -z options for Automation Framework lite
        if (!includePaths.isEmpty() || !excludePaths.isEmpty() || strength != null
                || (scanMode != null && !"BASELINE".equalsIgnoreCase(scanMode))) {
            StringBuilder z = new StringBuilder();
            if (zapOptions != null && !zapOptions.isBlank()) z.append(zapOptions).append(" ");
            if (scanMode != null && !"BASELINE".equalsIgnoreCase(scanMode)) {
                z.append("-config scan.mode=").append(scanMode.toLowerCase(Locale.ROOT)).append(" ");
            }
            if (strength != null && !strength.isBlank()) {
                z.append("-config attackStrength=").append(strength.toUpperCase(Locale.ROOT)).append(" ");
            }
            for (String p : includePaths) {
                z.append("-config spider.include=").append(p).append(" ");
            }
            for (String p : excludePaths) {
                z.append("-config spider.exclude=").append(p).append(" ");
            }
            String merged = z.toString().trim();
            if (!merged.isBlank() && !args.contains("-z")) {
                args.add("-z");
                args.add(merged);
            } else if (!merged.isBlank() && args.contains("-z")) {
                int idx = args.indexOf("-z");
                if (idx >= 0 && idx + 1 < args.size()) {
                    args.set(idx + 1, args.get(idx + 1) + " " + merged);
                }
            }
        }
        return args;
    }

    private ZapPolicyEntity require(UUID id) {
        return policyRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("ZAP policy not found"));
    }

    private Map<String, Object> toView(ZapPolicyEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("scanMode", e.getScanMode());
        m.put("ajaxSpider", e.isAjaxSpider());
        m.put("maxDurationMin", e.getMaxDurationMin());
        m.put("alertThreshold", e.getAlertThreshold());
        m.put("strength", e.getStrength());
        m.put("includePaths", parseStringList(e.getIncludePathsJson()));
        m.put("excludePaths", parseStringList(e.getExcludePathsJson()));
        m.put("failOnWarn", e.isFailOnWarn());
        m.put("configFile", e.getConfigFile());
        m.put("contextFile", e.getContextFile());
        m.put("inlineConfig", e.getInlineConfig());
        m.put("zapOptions", e.getZapOptions());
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

    private static String normalizeMode(String raw) {
        if (raw == null || raw.isBlank()) return "BASELINE";
        String m = raw.trim().toUpperCase(Locale.ROOT);
        return MODES.contains(m) ? m : "BASELINE";
    }

    private static String normalizeThreshold(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String t = raw.trim().toUpperCase(Locale.ROOT);
        return THRESHOLDS.contains(t) ? t : "MEDIUM";
    }

    private static String normalizeStrength(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String s = raw.trim().toUpperCase(Locale.ROOT);
        return STRENGTHS.contains(s) ? s : "MEDIUM";
    }

    private static Integer parseInt(Object raw) {
        if (raw == null) return null;
        try {
            int v = Integer.parseInt(String.valueOf(raw).trim());
            return v <= 0 ? null : v;
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean bool(Map<String, Object> m, String key, boolean def) {
        if (m == null || m.get(key) == null) return def;
        return Boolean.parseBoolean(String.valueOf(m.get(key)));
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
