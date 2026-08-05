package com.vulnscan.engine.policy;

import com.vulnscan.core.entity.QualityProfileActivationEntity;
import com.vulnscan.core.entity.QualityProfileBindingEntity;
import com.vulnscan.core.entity.QualityProfileEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.QualityProfileActivationRepository;
import com.vulnscan.core.repository.QualityProfileBindingRepository;
import com.vulnscan.core.repository.QualityProfileRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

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
 * Wave 68 — Sonar quality profiles lite (per-language rule activation + severity).
 * Complements quality gates (thresholds) and Semgrep rulesets (CLI configs).
 */
@Service
public class QualityProfileService {

    private static final String SONAR_WAY = "Sonar Way lite";

    private static final List<Map<String, Object>> BUNDLED_SEEDS = List.of(
            Map.of("language", "java", "rules", List.of(
                    "builtin:sql-injection-sink", "builtin:command-injection",
                    "builtin:hardcoded-password", "sast.sql-injection", "sast.xss-sink")),
            Map.of("language", "javascript", "rules", List.of(
                    "builtin:command-injection", "builtin:eval-usage",
                    "builtin:hardcoded-password", "sast.xss-sink")),
            Map.of("language", "python", "rules", List.of(
                    "builtin:sql-injection-sink", "builtin:command-injection",
                    "builtin:hardcoded-password", "builtin:eval-usage", "builtin:insecure-tls",
                    "sast.sql-injection")),
            Map.of("language", "go", "rules", List.of(
                    "builtin:insecure-tls", "sast.sql-injection"))
    );

    private final QualityProfileRepository profileRepository;
    private final QualityProfileActivationRepository activationRepository;
    private final QualityProfileBindingRepository bindingRepository;
    private final ApplicationRepository applicationRepository;
    private final RulePackService rulePackService;
    private final AuditService auditService;

    public QualityProfileService(QualityProfileRepository profileRepository,
                                 QualityProfileActivationRepository activationRepository,
                                 QualityProfileBindingRepository bindingRepository,
                                 ApplicationRepository applicationRepository,
                                 RulePackService rulePackService,
                                 AuditService auditService) {
        this.profileRepository = profileRepository;
        this.activationRepository = activationRepository;
        this.bindingRepository = bindingRepository;
        this.applicationRepository = applicationRepository;
        this.rulePackService = rulePackService;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> list(UUID tenantId, String language, Boolean enabled) {
        ensureBundled();
        List<QualityProfileEntity> rows = tenantId == null
                ? profileRepository.findAll()
                : profileRepository.findByTenantIdOrTenantIdIsNullOrderByLanguageAscNameAsc(tenantId);
        List<Map<String, Object>> items = new ArrayList<>();
        List<Map<String, Object>> bundled = new ArrayList<>();
        for (QualityProfileEntity e : rows) {
            if (language != null && !language.isBlank()
                    && !language.equalsIgnoreCase(e.getLanguage())) continue;
            if (enabled != null && e.isEnabled() != enabled) continue;
            Map<String, Object> v = toView(e, false);
            items.add(v);
            if (e.isBundled()) bundled.add(v);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("profiles", items);
        out.put("bundled", bundled);
        out.put("availableRules", catalogRuleKeys());
        out.put("cue", "Sonar quality profiles lite — remote catalog sync via /integrations/sonar (Wave 88)");
        return out;
    }

    public Map<String, Object> get(UUID id) {
        return toView(require(id), true);
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null) throw new IllegalArgumentException("body required");
        String name = str(body, "name");
        String language = normalizeLang(str(body, "language"));
        if (name == null || name.isBlank()) throw new IllegalArgumentException("name is required");
        if (language == null) throw new IllegalArgumentException("language is required");

        QualityProfileEntity e = new QualityProfileEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name.trim());
        e.setLanguage(language);
        e.setDescription(str(body, "description"));
        if (body.get("parentProfileId") != null) {
            try {
                e.setParentProfileId(UUID.fromString(String.valueOf(body.get("parentProfileId"))));
            } catch (Exception ignored) {
            }
        }
        e.setBundled(false);
        e.setEnabled(true);
        e.setSource("MANUAL");
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        e.setCreatedBy(actor);
        profileRepository.save(e);

        if (body.get("activations") instanceof List<?> acts) {
            replaceActivations(e.getId(), acts);
        } else if (e.getParentProfileId() != null) {
            copyActivations(e.getParentProfileId(), e.getId());
        }

        auditService.record("QUALITY_PROFILE_CREATED", actor, "QualityProfile", e.getId().toString(),
                e.getLanguage() + ":" + e.getName(), tenantId);
        Map<String, Object> out = toView(e, true);
        out.put("cue", "Quality profile created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, String actor, UUID tenantId) {
        QualityProfileEntity e = require(id);
        if (e.isBundled()) {
            if (body != null && body.get("enabled") != null) {
                e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            } else {
                throw new IllegalArgumentException("Bundled profiles only support enabled toggle");
            }
        } else if (body != null) {
            if (body.get("name") != null) e.setName(String.valueOf(body.get("name")).trim());
            if (body.get("description") != null) e.setDescription(String.valueOf(body.get("description")));
            if (body.get("language") != null) e.setLanguage(normalizeLang(String.valueOf(body.get("language"))));
            if (body.get("enabled") != null) e.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            if (body.get("activations") instanceof List<?> acts) {
                replaceActivations(e.getId(), acts);
            }
        }
        e.setUpdatedAt(Instant.now());
        profileRepository.save(e);
        auditService.record("QUALITY_PROFILE_UPDATED", actor, "QualityProfile", id.toString(),
                e.getName(), tenantId);
        Map<String, Object> out = toView(e, true);
        out.put("cue", "Quality profile updated");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor, UUID tenantId) {
        QualityProfileEntity e = require(id);
        if (e.isBundled()) {
            e.setEnabled(false);
            e.setUpdatedAt(Instant.now());
            profileRepository.save(e);
            return Map.of("deleted", false, "disabled", true, "id", id.toString(),
                    "cue", "Bundled profile soft-disabled");
        }
        activationRepository.deleteByProfileId(id);
        profileRepository.delete(e);
        auditService.record("QUALITY_PROFILE_DELETED", actor, "QualityProfile", id.toString(),
                e.getName(), tenantId);
        return Map.of("deleted", true, "id", id.toString(), "cue", "Quality profile deleted");
    }

    public Map<String, Object> listActivations(UUID profileId) {
        QualityProfileEntity e = require(profileId);
        List<Map<String, Object>> items = activationRepository.findByProfileIdOrderByRuleKeyAsc(profileId)
                .stream().map(this::activationView).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("profileId", profileId.toString());
        out.put("language", e.getLanguage());
        out.put("count", items.size());
        out.put("activations", items);
        out.put("cue", "Profile rule activations");
        return out;
    }

    @Transactional
    public Map<String, Object> putActivations(UUID profileId, Map<String, Object> body,
                                              String actor, UUID tenantId) {
        QualityProfileEntity e = require(profileId);
        if (e.isBundled()) {
            throw new IllegalArgumentException("Cannot replace activations on bundled profile — copy first");
        }
        Object acts = body == null ? null : body.get("activations");
        if (!(acts instanceof List<?> list)) {
            throw new IllegalArgumentException("activations array required");
        }
        replaceActivations(profileId, list);
        e.setUpdatedAt(Instant.now());
        profileRepository.save(e);
        auditService.record("QUALITY_PROFILE_ACTIVATIONS", actor, "QualityProfile", profileId.toString(),
                "count=" + list.size(), tenantId);
        return listActivations(profileId);
    }

    @Transactional
    public Map<String, Object> activate(UUID profileId, Map<String, Object> body,
                                        String actor, UUID tenantId) {
        QualityProfileEntity e = require(profileId);
        if (e.isBundled()) {
            throw new IllegalArgumentException("Cannot mutate bundled profile — copy first");
        }
        String ruleKey = body == null ? null : str(body, "ruleKey");
        if (ruleKey == null || ruleKey.isBlank()) throw new IllegalArgumentException("ruleKey required");
        QualityProfileActivationEntity a = activationRepository.findByProfileIdAndRuleKey(profileId, ruleKey)
                .orElseGet(QualityProfileActivationEntity::new);
        if (a.getId() == null) {
            a.setId(UUID.randomUUID());
            a.setProfileId(profileId);
            a.setRuleKey(ruleKey.trim());
            a.setCreatedAt(Instant.now());
        }
        a.setActive(true);
        if (body != null && body.get("severity") != null) {
            a.setSeverity(String.valueOf(body.get("severity")).trim().toUpperCase(Locale.ROOT));
        }
        a.setUpdatedAt(Instant.now());
        activationRepository.save(a);
        e.setUpdatedAt(Instant.now());
        profileRepository.save(e);
        auditService.record("QUALITY_PROFILE_ACTIVATE", actor, "QualityProfile", profileId.toString(),
                ruleKey, tenantId);
        Map<String, Object> out = activationView(a);
        out.put("cue", "Rule activated");
        return out;
    }

    @Transactional
    public Map<String, Object> deactivate(UUID profileId, Map<String, Object> body,
                                          String actor, UUID tenantId) {
        QualityProfileEntity e = require(profileId);
        if (e.isBundled()) {
            throw new IllegalArgumentException("Cannot mutate bundled profile — copy first");
        }
        String ruleKey = body == null ? null : str(body, "ruleKey");
        if (ruleKey == null || ruleKey.isBlank()) throw new IllegalArgumentException("ruleKey required");
        QualityProfileActivationEntity a = activationRepository.findByProfileIdAndRuleKey(profileId, ruleKey)
                .orElseGet(() -> {
                    QualityProfileActivationEntity n = new QualityProfileActivationEntity();
                    n.setId(UUID.randomUUID());
                    n.setProfileId(profileId);
                    n.setRuleKey(ruleKey.trim());
                    n.setCreatedAt(Instant.now());
                    return n;
                });
        a.setActive(false);
        a.setUpdatedAt(Instant.now());
        activationRepository.save(a);
        e.setUpdatedAt(Instant.now());
        profileRepository.save(e);
        auditService.record("QUALITY_PROFILE_DEACTIVATE", actor, "QualityProfile", profileId.toString(),
                ruleKey, tenantId);
        Map<String, Object> out = activationView(a);
        out.put("cue", "Rule deactivated");
        return out;
    }

    @Transactional
    public Map<String, Object> copy(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("sourceId") == null) {
            throw new IllegalArgumentException("sourceId required");
        }
        UUID sourceId = UUID.fromString(String.valueOf(body.get("sourceId")));
        QualityProfileEntity src = require(sourceId);
        String name = str(body, "name");
        if (name == null || name.isBlank()) name = src.getName() + " (copy)";
        Map<String, Object> createBody = new LinkedHashMap<>();
        createBody.put("name", name);
        createBody.put("language", src.getLanguage());
        createBody.put("description", "Copy of " + src.getName());
        createBody.put("parentProfileId", src.getId().toString());
        Map<String, Object> created = create(createBody, tenantId, actor);
        created.put("cue", "Profile copied — activations cloned");
        return created;
    }

    public Map<String, Object> validate(Map<String, Object> body) {
        List<String> issues = new ArrayList<>();
        String language = body == null ? null : normalizeLang(str(body, "language"));
        if (language == null) issues.add("language required");
        Set<String> known = new LinkedHashSet<>(catalogRuleKeys());
        List<String> ruleKeys = new ArrayList<>();
        if (body != null && body.get("ruleKeys") instanceof List<?> list) {
            for (Object o : list) {
                if (o == null) continue;
                String k = String.valueOf(o).trim();
                ruleKeys.add(k);
                if (!known.contains(k) && !k.startsWith("builtin:") && !k.startsWith("sast.")) {
                    issues.add("unknown ruleKey: " + k);
                }
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", issues.isEmpty());
        out.put("language", language);
        out.put("ruleKeys", ruleKeys);
        out.put("issues", issues);
        out.put("cue", "Quality profile validate (dry) — against builtin + pack catalog");
        return out;
    }

    public Map<String, Object> resolve(Map<String, Object> body, UUID tenantId) {
        ensureBundled();
        QualityProfileFilter filter = resolveFilter(body);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("filtering", filter.enabled());
        out.put("activeRules", new ArrayList<>(filter.activeRuleKeys()));
        out.put("severityOverrides", filter.severityOverrides());
        out.put("source", filter.source());
        out.put("cue", "Resolved quality profile filter — source=" + filter.source());
        return out;
    }

    public Map<String, Object> listBindings(UUID applicationId) {
        if (applicationId == null) throw new IllegalArgumentException("applicationId required");
        ensureBundled();
        List<Map<String, Object>> bindings = new ArrayList<>();
        for (QualityProfileBindingEntity b : bindingRepository.findByApplicationIdOrderByLanguageAsc(applicationId)) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", b.getId().toString());
            row.put("profileId", b.getProfileId().toString());
            row.put("language", b.getLanguage());
            row.put("enabled", b.isEnabled());
            profileRepository.findById(b.getProfileId()).ifPresent(p -> row.put("name", p.getName()));
            bindings.add(row);
        }
        Map<String, Object> resolved = resolve(Map.of("applicationId", applicationId.toString()), null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("count", bindings.size());
        out.put("bindings", bindings);
        out.put("resolved", resolved);
        out.put("cue", "Application quality profile bindings");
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
        String mode = body == null || body.get("mode") == null
                ? "REPLACE" : String.valueOf(body.get("mode")).trim().toUpperCase(Locale.ROOT);
        if ("REPLACE".equals(mode)) {
            bindingRepository.deleteByApplicationId(applicationId);
        }
        List<?> bindings = body == null ? List.of() : (body.get("bindings") instanceof List<?> l ? l : List.of());
        // Also accept profileIds shorthand — bind each profile's language
        if (bindings.isEmpty() && body != null && body.get("profileIds") instanceof List<?> ids) {
            List<Map<String, Object>> derived = new ArrayList<>();
            for (Object o : ids) {
                try {
                    QualityProfileEntity p = require(UUID.fromString(String.valueOf(o)));
                    derived.add(Map.of("profileId", p.getId().toString(), "language", p.getLanguage()));
                } catch (Exception ignored) {
                }
            }
            bindings = derived;
        }
        for (Object o : bindings) {
            if (!(o instanceof Map<?, ?> m)) continue;
            UUID profileId = UUID.fromString(String.valueOf(m.get("profileId")));
            QualityProfileEntity p = require(profileId);
            String lang = m.get("language") == null ? p.getLanguage()
                    : normalizeLang(String.valueOf(m.get("language")));
            QualityProfileBindingEntity b = new QualityProfileBindingEntity();
            b.setId(UUID.randomUUID());
            b.setTenantId(tenantId);
            b.setApplicationId(applicationId);
            b.setProfileId(profileId);
            b.setLanguage(lang);
            b.setEnabled(true);
            b.setCreatedAt(Instant.now());
            b.setCreatedBy(actor);
            bindingRepository.save(b);
        }
        auditService.record("QUALITY_PROFILE_BOUND", actor, "Application", applicationId.toString(),
                "bindings=" + bindings.size(), tenantId);
        Map<String, Object> out = listBindings(applicationId);
        out.put("mode", mode);
        out.put("cue", "Quality profiles bound to application");
        return out;
    }

    public Map<String, Object> preview(UUID applicationId, Map<String, Object> body) {
        Map<String, Object> req = new LinkedHashMap<>();
        if (body != null) req.putAll(body);
        req.put("applicationId", applicationId.toString());
        Map<String, Object> resolved = resolve(req, null);
        resolved.put("cue", "Application quality profile preview (dry resolve)");
        return resolved;
    }

    /** For CodeScanner — options.qualityProfileId / applicationId. */
    public QualityProfileFilter filterForScan(Map<String, String> options) {
        Map<String, Object> body = new LinkedHashMap<>();
        if (options != null) {
            if (options.get("qualityProfileId") != null) {
                body.put("profileId", options.get("qualityProfileId"));
            }
            if (options.get("applicationId") != null) {
                body.put("applicationId", options.get("applicationId"));
            }
            if (options.get("language") != null) {
                body.put("language", options.get("language"));
            }
        }
        return resolveFilter(body);
    }

    private QualityProfileFilter resolveFilter(Map<String, Object> body) {
        ensureBundled();
        Set<String> active = new LinkedHashSet<>();
        Map<String, String> severity = new LinkedHashMap<>();
        String source = "none";

        if (body != null && body.get("profileId") != null) {
            try {
                UUID pid = UUID.fromString(String.valueOf(body.get("profileId")));
                collectActivations(pid, active, severity);
                source = "profile";
            } catch (Exception ignored) {
            }
        }

        if (active.isEmpty() && body != null && body.get("applicationId") != null) {
            try {
                UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
                String langFilter = body.get("language") == null ? null
                        : normalizeLang(String.valueOf(body.get("language")));
                for (QualityProfileBindingEntity b : bindingRepository.findByApplicationIdOrderByLanguageAsc(appId)) {
                    if (!b.isEnabled()) continue;
                    if (langFilter != null && !langFilter.equalsIgnoreCase(b.getLanguage())) continue;
                    collectActivations(b.getProfileId(), active, severity);
                }
                if (!active.isEmpty()) source = "application";
            } catch (Exception ignored) {
            }
        }

        if (active.isEmpty()) {
            return QualityProfileFilter.disabled();
        }
        return new QualityProfileFilter(true, active, severity, source);
    }

    private void collectActivations(UUID profileId, Set<String> active, Map<String, String> severity) {
        for (QualityProfileActivationEntity a : activationRepository.findByProfileIdOrderByRuleKeyAsc(profileId)) {
            if (!a.isActive()) continue;
            active.add(a.getRuleKey());
            if (a.getSeverity() != null && !a.getSeverity().isBlank()) {
                severity.put(a.getRuleKey(), a.getSeverity().toUpperCase(Locale.ROOT));
            }
        }
    }

    @Transactional
    protected void ensureBundled() {
        if (profileRepository.countByBundledTrue() > 0) return;
        Instant now = Instant.now();
        for (Map<String, Object> seed : BUNDLED_SEEDS) {
            String lang = String.valueOf(seed.get("language"));
            QualityProfileEntity e = new QualityProfileEntity();
            e.setId(UUID.randomUUID());
            e.setTenantId(null);
            e.setName(SONAR_WAY);
            e.setLanguage(lang);
            e.setDescription("Bundled Sonar Way lite for " + lang);
            e.setBundled(true);
            e.setEnabled(true);
            e.setSource("BUNDLED");
            e.setCreatedAt(now);
            e.setUpdatedAt(now);
            e.setCreatedBy("system");
            profileRepository.save(e);
            @SuppressWarnings("unchecked")
            List<String> rules = (List<String>) seed.get("rules");
            for (String ruleKey : rules) {
                QualityProfileActivationEntity a = new QualityProfileActivationEntity();
                a.setId(UUID.randomUUID());
                a.setProfileId(e.getId());
                a.setRuleKey(ruleKey);
                a.setActive(true);
                a.setCreatedAt(now);
                a.setUpdatedAt(now);
                activationRepository.save(a);
            }
        }
    }

    private void replaceActivations(UUID profileId, List<?> acts) {
        activationRepository.deleteByProfileId(profileId);
        Instant now = Instant.now();
        for (Object o : acts) {
            if (!(o instanceof Map<?, ?> m)) continue;
            Object rk = m.get("ruleKey");
            if (rk == null) continue;
            QualityProfileActivationEntity a = new QualityProfileActivationEntity();
            a.setId(UUID.randomUUID());
            a.setProfileId(profileId);
            a.setRuleKey(String.valueOf(rk).trim());
            a.setActive(m.get("active") == null || Boolean.parseBoolean(String.valueOf(m.get("active"))));
            if (m.get("severity") != null) {
                a.setSeverity(String.valueOf(m.get("severity")).trim().toUpperCase(Locale.ROOT));
            }
            a.setCreatedAt(now);
            a.setUpdatedAt(now);
            activationRepository.save(a);
        }
    }

    private void copyActivations(UUID fromId, UUID toId) {
        Instant now = Instant.now();
        for (QualityProfileActivationEntity src : activationRepository.findByProfileIdOrderByRuleKeyAsc(fromId)) {
            QualityProfileActivationEntity a = new QualityProfileActivationEntity();
            a.setId(UUID.randomUUID());
            a.setProfileId(toId);
            a.setRuleKey(src.getRuleKey());
            a.setActive(src.isActive());
            a.setSeverity(src.getSeverity());
            a.setCreatedAt(now);
            a.setUpdatedAt(now);
            activationRepository.save(a);
        }
    }

    private List<String> catalogRuleKeys() {
        List<String> keys = new ArrayList<>(List.of(
                "builtin:sql-injection-sink", "builtin:command-injection",
                "builtin:hardcoded-password", "builtin:insecure-tls", "builtin:eval-usage"));
        for (Map<String, Object> r : rulePackService.listFamily("sast")) {
            if (r.get("id") != null) keys.add(String.valueOf(r.get("id")));
        }
        return keys;
    }

    private QualityProfileEntity require(UUID id) {
        return profileRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Quality profile not found"));
    }

    private Map<String, Object> toView(QualityProfileEntity e, boolean withActivations) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("language", e.getLanguage());
        m.put("description", e.getDescription());
        m.put("parentProfileId", e.getParentProfileId() == null ? null : e.getParentProfileId().toString());
        m.put("bundled", e.isBundled());
        m.put("enabled", e.isEnabled());
        m.put("externalId", e.getExternalId());
        m.put("source", e.getSource());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        if (withActivations) {
            List<Map<String, Object>> acts = activationRepository.findByProfileIdOrderByRuleKeyAsc(e.getId())
                    .stream().map(this::activationView).toList();
            m.put("activations", acts);
            m.put("activationCount", acts.size());
            m.put("activeCount", acts.stream().filter(a -> Boolean.TRUE.equals(a.get("active"))).count());
        }
        return m;
    }

    private Map<String, Object> activationView(QualityProfileActivationEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("ruleKey", a.getRuleKey());
        m.put("active", a.isActive());
        m.put("severity", a.getSeverity());
        return m;
    }

    private static String normalizeLang(String raw) {
        if (raw == null || raw.isBlank()) return null;
        return raw.trim().toLowerCase(Locale.ROOT);
    }

    private static String str(Map<String, Object> m, String key) {
        if (m == null || m.get(key) == null) return null;
        String s = String.valueOf(m.get(key)).trim();
        return s.isBlank() || "null".equalsIgnoreCase(s) ? null : s;
    }
}
