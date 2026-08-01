package com.vulnscan.engine.policy;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.NucleiTemplatesetBindingEntity;
import com.vulnscan.core.entity.NucleiTemplatesetEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.NucleiTemplatesetBindingRepository;
import com.vulnscan.core.repository.NucleiTemplatesetRepository;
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
 * Wave 73 — Nuclei template registry lite.
 * Catalog + app bindings + resolve into Nuclei CLI args (not ProjectDiscovery Cloud SaaS).
 */
@Service
public class NucleiTemplatesetService {

    private static final List<Map<String, String>> BUNDLED = List.of(
            Map.of("name", "cves", "description", "CVE-tagged templates",
                    "tags", "cve", "severities", "critical,high,medium"),
            Map.of("name", "exposures", "description", "Exposure / panel templates",
                    "tags", "exposure,panel", "severities", "critical,high,medium"),
            Map.of("name", "misconfiguration", "description", "Misconfiguration templates",
                    "tags", "misconfig", "severities", "critical,high,medium"),
            Map.of("name", "vulnerabilities", "description", "Generic vuln templates",
                    "tags", "vuln", "severities", "critical,high,medium"),
            Map.of("name", "technologies", "description", "Technology detection templates",
                    "tags", "tech", "severities", "info,low,medium"),
            Map.of("name", "critical-high", "description", "Severity floor critical+high",
                    "tags", "", "severities", "critical,high")
    );

    private final NucleiTemplatesetRepository templatesetRepository;
    private final NucleiTemplatesetBindingRepository bindingRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public NucleiTemplatesetService(NucleiTemplatesetRepository templatesetRepository,
                                    NucleiTemplatesetBindingRepository bindingRepository,
                                    ApplicationRepository applicationRepository,
                                    AuditService auditService) {
        this.templatesetRepository = templatesetRepository;
        this.bindingRepository = bindingRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> list(UUID tenantId, Boolean enabled) {
        ensureBundled();
        List<NucleiTemplatesetEntity> rows = tenantId == null
                ? templatesetRepository.findAll()
                : templatesetRepository.findByTenantIdOrTenantIdIsNullOrderByNameAsc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<Map<String, Object>> bundled = new ArrayList<>();
        for (NucleiTemplatesetEntity e : rows) {
            if (enabled != null && e.isEnabled() != enabled) continue;
            Map<String, Object> v = toView(e);
            items.add(v);
            if (e.isBundled()) bundled.add(v);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("templatesets", items);
        out.put("bundled", bundled);
        out.put("cue", "Nuclei template registry — not ProjectDiscovery Cloud / nuclei-templates SaaS sync");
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
        List<String> tags = parseStringList(body.get("tags"));
        List<String> templates = parseStringList(body.get("templates"));
        List<String> exclude = parseStringList(body.get("excludeTags"));
        List<String> severities = parseStringList(body.get("severities"));
        List<String> protocols = parseStringList(body.get("protocols"));
        String templateDir = str(body, "templateDir");
        String inline = str(body, "inlineYaml");
        if (tags.isEmpty() && templates.isEmpty() && exclude.isEmpty() && severities.isEmpty()
                && protocols.isEmpty() && (templateDir == null || templateDir.isBlank())
                && (inline == null || inline.isBlank())) {
            throw new IllegalArgumentException(
                    "tags, templates, excludeTags, severities, protocols, templateDir, or inlineYaml required");
        }
        NucleiTemplatesetEntity e = new NucleiTemplatesetEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setDescription(str(body, "description"));
        e.setTagsJson(writeJson(tags));
        e.setTemplatesJson(writeJson(templates));
        e.setExcludeTagsJson(writeJson(exclude));
        e.setSeveritiesJson(writeJson(normalizeSeverities(severities)));
        e.setProtocolsJson(writeJson(protocols));
        e.setTemplateDir(templateDir);
        e.setInlineYaml(inline);
        e.setRateLimit(parseInt(body.get("rateLimit")));
        e.setConcurrency(parseInt(body.get("concurrency")));
        e.setBundled(false);
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        templatesetRepository.save(e);
        auditService.record("NUCLEI_TEMPLATESET_CREATED", actor, "NucleiTemplateset", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Nuclei templateset created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        NucleiTemplatesetEntity e = require(id);
        if (e.isBundled()) {
            if (body != null && body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            } else {
                throw new IllegalArgumentException("Bundled templatesets only support enabled toggle");
            }
        } else if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("description") != null) e.setDescription(String.valueOf(body.get("description")));
            if (body.get("tags") != null) e.setTagsJson(writeJson(parseStringList(body.get("tags"))));
            if (body.get("templates") != null) e.setTemplatesJson(writeJson(parseStringList(body.get("templates"))));
            if (body.get("excludeTags") != null) e.setExcludeTagsJson(writeJson(parseStringList(body.get("excludeTags"))));
            if (body.get("severities") != null) {
                e.setSeveritiesJson(writeJson(normalizeSeverities(parseStringList(body.get("severities")))));
            }
            if (body.get("protocols") != null) e.setProtocolsJson(writeJson(parseStringList(body.get("protocols"))));
            if (body.get("templateDir") != null) e.setTemplateDir(String.valueOf(body.get("templateDir")));
            if (body.get("inlineYaml") != null) e.setInlineYaml(String.valueOf(body.get("inlineYaml")));
            if (body.get("rateLimit") != null) e.setRateLimit(parseInt(body.get("rateLimit")));
            if (body.get("concurrency") != null) e.setConcurrency(parseInt(body.get("concurrency")));
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        }
        e.setUpdatedAt(Instant.now());
        templatesetRepository.save(e);
        auditService.record("NUCLEI_TEMPLATESET_UPDATED", actor, "NucleiTemplateset", id.toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Nuclei templateset updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor, UUID tenantId) {
        NucleiTemplatesetEntity e = require(id);
        if (e.isBundled()) {
            e.setEnabled(false);
            e.setUpdatedAt(Instant.now());
            templatesetRepository.save(e);
            return Map.of("deleted", false, "disabled", true, "id", id.toString(),
                    "cue", "Bundled templateset soft-disabled");
        }
        templatesetRepository.delete(e);
        auditService.record("NUCLEI_TEMPLATESET_DELETED", actor, "NucleiTemplateset", id.toString(),
                e.getName(), tenantId);
        return Map.of("deleted", true, "id", id.toString(), "cue", "Nuclei templateset deleted");
    }

    public Map<String, Object> validate(Map<String, Object> body) {
        List<String> tags = body == null ? List.of() : parseStringList(body.get("tags"));
        List<String> templates = body == null ? List.of() : parseStringList(body.get("templates"));
        List<String> severities = body == null ? List.of() : parseStringList(body.get("severities"));
        String inline = body == null ? null : str(body, "inlineYaml");
        String templateDir = body == null ? null : str(body, "templateDir");
        List<String> issues = new ArrayList<>();
        if (tags.isEmpty() && templates.isEmpty() && severities.isEmpty()
                && (inline == null || inline.isBlank())
                && (templateDir == null || templateDir.isBlank())
                && (body == null || parseStringList(body.get("excludeTags")).isEmpty())
                && (body == null || parseStringList(body.get("protocols")).isEmpty())) {
            issues.add("tags, templates, severities, protocols, templateDir, or inlineYaml required");
        }
        if (inline != null && !inline.isBlank() && !inline.contains("id:")) {
            issues.add("inlineYaml should typically contain an id: key");
        }
        Map<String, Object> resolved = resolve(body == null ? Map.of() : body, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", issues.isEmpty());
        out.put("issues", issues);
        out.put("nucleiArgs", resolved.get("nucleiArgs"));
        out.put("cue", "Nuclei templateset validate (dry) — does not call ProjectDiscovery registry");
        return out;
    }

    public Map<String, Object> listBindings(UUID applicationId) {
        if (applicationId == null) throw new IllegalArgumentException("applicationId required");
        ensureBundled();
        List<Map<String, Object>> bindings = new ArrayList<>();
        for (NucleiTemplatesetBindingEntity b : bindingRepository
                .findByApplicationIdOrderByPriorityAscCreatedAtAsc(applicationId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", b.getId().toString());
            row.put("templatesetId", b.getTemplatesetId().toString());
            row.put("priority", b.getPriority());
            row.put("enabled", b.isEnabled());
            templatesetRepository.findById(b.getTemplatesetId()).ifPresent(rs -> {
                row.put("name", rs.getName());
                row.put("tags", parseStringList(rs.getTagsJson()));
                row.put("severities", parseStringList(rs.getSeveritiesJson()));
            });
            bindings.add(row);
        }
        Map<String, Object> resolved = resolve(Map.of("applicationId", applicationId.toString()), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("count", bindings.size());
        out.put("bindings", bindings);
        out.put("resolved", resolved);
        out.put("cue", "Application Nuclei templateset bindings");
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
        List<UUID> ids = parseUuidList(body == null ? null : body.get("templatesetIds"));
        if (ids.isEmpty() && body != null) ids = parseUuidList(body.get("rulesetIds"));
        String mode = body == null || body.get("mode") == null
                ? "REPLACE" : String.valueOf(body.get("mode")).trim().toUpperCase(Locale.ROOT);
        if ("REPLACE".equals(mode)) {
            bindingRepository.deleteByApplicationId(applicationId);
        }
        int priority = 10;
        List<Map<String, Object>> created = new ArrayList<>();
        for (UUID tid : ids) {
            NucleiTemplatesetEntity rs = require(tid);
            NucleiTemplatesetBindingEntity b = new NucleiTemplatesetBindingEntity();
            b.setId(UUID.randomUUID());
            b.setTenantId(tenantId);
            b.setApplicationId(applicationId);
            b.setTemplatesetId(rs.getId());
            b.setPriority(priority);
            priority += 10;
            b.setEnabled(true);
            b.setCreatedAt(Instant.now());
            b.setCreatedBy(actor);
            bindingRepository.save(b);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("bindingId", b.getId().toString());
            row.put("templatesetId", rs.getId().toString());
            row.put("name", rs.getName());
            row.put("priority", b.getPriority());
            created.add(row);
        }
        auditService.record("NUCLEI_TEMPLATESET_BOUND", actor, "Application", applicationId.toString(),
                "templatesets=" + ids.size(), tenantId);
        Map<String, Object> out = listBindings(applicationId);
        out.put("bound", created);
        out.put("mode", mode);
        out.put("cue", "Nuclei templatesets bound to application");
        return out;
    }

    public Map<String, Object> preview(UUID applicationId, Map<String, Object> body) {
        Map<String, Object> req = new LinkedHashMap<>();
        if (body != null) req.putAll(body);
        req.put("applicationId", applicationId.toString());
        Map<String, Object> resolved = resolve(req, null);
        resolved.put("cue", "Application Nuclei templateset preview (dry resolve)");
        return resolved;
    }

    /**
     * Resolve Nuclei CLI args.
     * Precedence: explicit options → application bindings → default severity critical,high,medium.
     */
    public Map<String, Object> resolve(Map<String, Object> body, UUID tenantId) {
        ensureBundled();
        String source = "fallback";
        List<String> tags = new ArrayList<>();
        List<String> templates = new ArrayList<>();
        List<String> excludeTags = new ArrayList<>();
        List<String> severities = new ArrayList<>();
        List<String> protocols = new ArrayList<>();
        List<String> templateDirs = new ArrayList<>();
        List<Path> tempFiles = new ArrayList<>();
        Integer rateLimit = null;
        Integer concurrency = null;

        if (body != null) {
            List<String> et = parseStringList(body.get("tags"));
            List<String> em = parseStringList(body.get("templates"));
            if (em.isEmpty()) em = parseStringList(body.get("nucleiTemplates"));
            List<String> ee = parseStringList(body.get("excludeTags"));
            List<String> es = parseStringList(body.get("severities"));
            if (es.isEmpty()) es = parseStringList(body.get("severity"));
            List<String> ep = parseStringList(body.get("protocols"));
            String dir = str(body, "templateDir");
            String inline = str(body, "inlineYaml");
            boolean hasExplicit = !et.isEmpty() || !em.isEmpty() || !ee.isEmpty() || !es.isEmpty()
                    || !ep.isEmpty() || (dir != null && !dir.isBlank())
                    || (inline != null && !inline.isBlank())
                    || body.get("rateLimit") != null || body.get("concurrency") != null;
            if (hasExplicit) {
                tags.addAll(et);
                templates.addAll(em);
                excludeTags.addAll(ee);
                severities.addAll(normalizeSeverities(es));
                protocols.addAll(ep);
                if (dir != null && !dir.isBlank()) templateDirs.add(dir);
                if (inline != null && !inline.isBlank()) {
                    Path f = writeInline(inline, tempFiles);
                    if (f != null) templates.add(f.toAbsolutePath().toString());
                }
                rateLimit = parseInt(body.get("rateLimit"));
                concurrency = parseInt(body.get("concurrency"));
                source = "options";
            }
        }

        if ("fallback".equals(source) && body != null && body.get("applicationId") != null) {
            try {
                UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
                for (NucleiTemplatesetBindingEntity b : bindingRepository
                        .findByApplicationIdOrderByPriorityAscCreatedAtAsc(appId)) {
                    if (!b.isEnabled()) continue;
                    NucleiTemplatesetEntity rs = templatesetRepository.findById(b.getTemplatesetId()).orElse(null);
                    if (rs == null || !rs.isEnabled()) continue;
                    mergeSet(rs, tags, templates, excludeTags, severities, protocols, templateDirs, tempFiles);
                    if (rs.getRateLimit() != null) rateLimit = rs.getRateLimit();
                    if (rs.getConcurrency() != null) concurrency = rs.getConcurrency();
                }
                if (!tags.isEmpty() || !templates.isEmpty() || !excludeTags.isEmpty()
                        || !severities.isEmpty() || !protocols.isEmpty() || !templateDirs.isEmpty()) {
                    source = "application";
                }
            } catch (Exception ignored) {
            }
        }

        tags = dedupe(tags);
        templates = dedupe(templates);
        excludeTags = dedupe(excludeTags);
        severities = dedupe(normalizeSeverities(severities));
        protocols = dedupe(protocols);
        templateDirs = dedupe(templateDirs);

        if (severities.isEmpty() && "fallback".equals(source)) {
            severities = List.of("critical", "high", "medium");
        }

        List<String> nucleiArgs = buildArgs(tags, templates, excludeTags, severities, protocols,
                templateDirs, rateLimit, concurrency);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tags", tags);
        out.put("templates", templates);
        out.put("excludeTags", excludeTags);
        out.put("severities", severities);
        out.put("protocols", protocols);
        out.put("templateDirs", templateDirs);
        out.put("rateLimit", rateLimit);
        out.put("concurrency", concurrency);
        out.put("nucleiArgs", nucleiArgs);
        out.put("source", source);
        out.put("tempFiles", tempFiles.stream().map(p -> p.toAbsolutePath().toString()).toList());
        out.put("cue", "Resolved Nuclei args — source=" + source);
        return out;
    }

    @SuppressWarnings("unchecked")
    public List<String> argsForScan(Map<String, String> options) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (options != null) {
            copyOpt(options, body, "tags");
            copyOpt(options, body, "templates");
            copyOpt(options, body, "nucleiTemplates");
            copyOpt(options, body, "excludeTags");
            copyOpt(options, body, "severities");
            copyOpt(options, body, "severity");
            copyOpt(options, body, "protocols");
            copyOpt(options, body, "templateDir");
            copyOpt(options, body, "inlineYaml");
            copyOpt(options, body, "rateLimit");
            copyOpt(options, body, "concurrency");
            copyOpt(options, body, "applicationId");
            if (options.get("nucleiTags") != null) body.put("tags", options.get("nucleiTags"));
            if (options.get("nucleiSeverity") != null) body.put("severities", options.get("nucleiSeverity"));
        }
        Object args = resolve(body, null).get("nucleiArgs");
        if (args instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) if (o != null) out.add(String.valueOf(o));
            return out;
        }
        return List.of("-severity", "critical,high,medium");
    }

    @Transactional
    protected void ensureBundled() {
        if (templatesetRepository.countByBundledTrue() > 0) return;
        Instant now = Instant.now();
        for (Map<String, String> b : BUNDLED) {
            NucleiTemplatesetEntity e = new NucleiTemplatesetEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(null);
            e.setName(b.get("name"));
            e.setDescription(b.get("description"));
            e.setTagsJson(writeJson(parseStringList(b.get("tags"))));
            e.setTemplatesJson("[]");
            e.setExcludeTagsJson("[]");
            e.setSeveritiesJson(writeJson(normalizeSeverities(parseStringList(b.get("severities")))));
            e.setProtocolsJson("[]");
            e.setBundled(true);
            e.setEnabled(true);
            e.setCreatedAt(now);
            e.setUpdatedAt(now);
            e.setCreatedBy("system");
            templatesetRepository.save(e);
        }
    }

    private void mergeSet(NucleiTemplatesetEntity rs,
                          List<String> tags, List<String> templates, List<String> excludeTags,
                          List<String> severities, List<String> protocols, List<String> templateDirs,
                          List<Path> tempFiles) {
        tags.addAll(parseStringList(rs.getTagsJson()));
        templates.addAll(parseStringList(rs.getTemplatesJson()));
        excludeTags.addAll(parseStringList(rs.getExcludeTagsJson()));
        severities.addAll(parseStringList(rs.getSeveritiesJson()));
        protocols.addAll(parseStringList(rs.getProtocolsJson()));
        if (rs.getTemplateDir() != null && !rs.getTemplateDir().isBlank()) {
            templateDirs.add(rs.getTemplateDir());
        }
        if (rs.getInlineYaml() != null && !rs.getInlineYaml().isBlank()) {
            Path f = writeInline(rs.getInlineYaml(), tempFiles);
            if (f != null) templates.add(f.toAbsolutePath().toString());
        }
    }

    private Path writeInline(String inline, List<Path> tempFiles) {
        try {
            Path f = Files.createTempFile("vulnscan-nuclei-", ".yaml");
            Files.writeString(f, inline, StandardCharsets.UTF_8);
            tempFiles.add(f);
            return f;
        } catch (Exception e) {
            return null;
        }
    }

    private static List<String> buildArgs(List<String> tags, List<String> templates,
                                          List<String> excludeTags, List<String> severities,
                                          List<String> protocols, List<String> templateDirs,
                                          Integer rateLimit, Integer concurrency) {
        List<String> args = new ArrayList<>();
        if (!tags.isEmpty()) {
            args.add("-tags");
            args.add(String.join(",", tags));
        }
        for (String t : templates) {
            args.add("-t");
            args.add(t);
        }
        for (String d : templateDirs) {
            args.add("-t");
            args.add(d);
        }
        if (!excludeTags.isEmpty()) {
            args.add("-etags");
            args.add(String.join(",", excludeTags));
        }
        if (!severities.isEmpty()) {
            args.add("-severity");
            args.add(String.join(",", severities));
        }
        if (!protocols.isEmpty()) {
            // Nuclei uses -type for protocol filters in newer versions; -pt is older alias
            args.add("-type");
            args.add(String.join(",", protocols));
        }
        if (rateLimit != null && rateLimit > 0) {
            args.add("-rate-limit");
            args.add(String.valueOf(rateLimit));
        }
        if (concurrency != null && concurrency > 0) {
            args.add("-c");
            args.add(String.valueOf(concurrency));
        }
        return args;
    }

    private NucleiTemplatesetEntity require(UUID id) {
        return templatesetRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Nuclei templateset not found"));
    }

    private Map<String, Object> toView(NucleiTemplatesetEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("tags", parseStringList(e.getTagsJson()));
        m.put("templates", parseStringList(e.getTemplatesJson()));
        m.put("excludeTags", parseStringList(e.getExcludeTagsJson()));
        m.put("severities", parseStringList(e.getSeveritiesJson()));
        m.put("protocols", parseStringList(e.getProtocolsJson()));
        m.put("templateDir", e.getTemplateDir());
        m.put("inlineYaml", e.getInlineYaml());
        m.put("rateLimit", e.getRateLimit());
        m.put("concurrency", e.getConcurrency());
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

    private static List<String> normalizeSeverities(List<String> in) {
        List<String> out = new ArrayList<>();
        for (String s : in) {
            if (s == null || s.isBlank()) continue;
            out.add(s.trim().toLowerCase(Locale.ROOT));
        }
        return out;
    }

    private static List<String> dedupe(List<String> in) {
        Set<String> seen = new LinkedHashSet<>();
        List<String> out = new ArrayList<>();
        for (String c : in) {
            if (c != null && !c.isBlank() && seen.add(c)) out.add(c);
        }
        return out;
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

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }

    private static void copyOpt(Map<String, String> options, Map<String, Object> body, String key) {
        if (options.get(key) != null) body.put(key, options.get(key));
    }
}
