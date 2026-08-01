package com.vulnscan.engine.policy;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.IgnoreRuleEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.IgnoreRuleRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.notify.NotificationChannelService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 37 — Trivy-ignore / {@code .vulnscanignore} style filters applied during scan ingest.
 * Wave 47 — expiry, scope, preview match count, expire-sweep digest.
 */
@Service
public class IgnorePolicyService {

    private final IgnoreRuleRepository repository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final NotificationChannelService notificationChannelService;

    public IgnorePolicyService(IgnoreRuleRepository repository,
                               FindingRepository findingRepository,
                               AuditService auditService,
                               NotificationChannelService notificationChannelService) {
        this.repository = repository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
        this.notificationChannelService = notificationChannelService;
    }

    public List<Map<String, Object>> list(UUID tenantId) {
        List<IgnoreRuleEntity> rows = tenantId == null
                ? repository.findByTenantIdIsNullOrderByCreatedAtDesc()
                : repository.findByTenantIdOrTenantIdIsNullOrderByCreatedAtDesc(tenantId);
        return rows.stream().map(this::toView).toList();
    }

    @Transactional
    public Map<String, Object> add(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("pattern") == null) {
            throw new IllegalArgumentException("pattern is required");
        }
        IgnoreRuleEntity e = new IgnoreRuleEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setKind(body.get("kind") == null ? "CVE" : String.valueOf(body.get("kind")).trim().toUpperCase(Locale.ROOT));
        e.setPattern(String.valueOf(body.get("pattern")).trim());
        e.setReason(body.get("reason") == null ? null : String.valueOf(body.get("reason")));
        String just = body.get("justification") == null ? e.getReason()
                : String.valueOf(body.get("justification"));
        e.setJustification(just);
        e.setScopeType(normalizeScope(body.get("scopeType") == null ? body.get("scope") : body.get("scopeType")));
        if (body.get("scopeValue") != null) {
            e.setScopeValue(blankToNull(String.valueOf(body.get("scopeValue"))));
        } else if (body.get("repo") != null) {
            e.setScopeType("REPO");
            e.setScopeValue(blankToNull(String.valueOf(body.get("repo"))));
        } else if (body.get("project") != null) {
            e.setScopeType("PROJECT");
            e.setScopeValue(blankToNull(String.valueOf(body.get("project"))));
        }
        if (body.get("expiresAt") != null) {
            e.setExpiresAt(Instant.parse(String.valueOf(body.get("expiresAt")).trim()));
        } else if (body.get("expiresInDays") instanceof Number n) {
            e.setExpiresAt(Instant.now().plus(Math.max(1, n.intValue()), ChronoUnit.DAYS));
        } else if (body.get("expiresOn") != null) {
            e.setExpiresAt(Instant.parse(String.valueOf(body.get("expiresOn")).trim()));
        }
        e.setCreatedAt(Instant.now());
        e.setCreatedBy(actor);
        repository.save(e);
        auditService.record("IGNORE_RULE_ADDED", actor, "IgnoreRule", e.getId().toString(),
                e.getKind() + ":" + e.getPattern(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("previewMatchCount", previewMatchCount(e, null));
        out.put("cue", "Ignore rule added — applied on next scan/import (expired/scoped rules skipped)");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor) {
        IgnoreRuleEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Ignore rule not found"));
        repository.delete(e);
        auditService.record("IGNORE_RULE_DELETED", actor, "IgnoreRule", id.toString(), e.getPattern(), e.getTenantId());
        return Map.of("deleted", true, "id", id.toString());
    }

    /** Wave 47 — preview how many open findings a rule (or draft body) would suppress. */
    @Transactional(readOnly = true)
    public Map<String, Object> preview(Map<String, Object> body, UUID tenantId) {
        IgnoreRuleEntity draft = draftFromBody(body);
        int matched = previewMatchCount(draft, body == null ? null : body.get("scanId"));
        List<Map<String, Object>> samples = sampleMatches(draft, 10);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("kind", draft.getKind());
        out.put("pattern", draft.getPattern());
        out.put("scopeType", draft.getScopeType());
        out.put("scopeValue", draft.getScopeValue());
        out.put("expiresAt", draft.getExpiresAt() == null ? null : draft.getExpiresAt().toString());
        out.put("matchCount", matched);
        out.put("samples", samples);
        out.put("cue", "Ignore preview against current findings — not applied until PUT /policies/ignores");
        return out;
    }

    /** Wave 47 — remove expired ignores and optionally notify channels. */
    @Transactional
    public Map<String, Object> expireSweep(UUID tenantId, String actor, boolean notify) {
        Instant now = Instant.now();
        List<IgnoreRuleEntity> all = tenantId == null
                ? repository.findByTenantIdIsNullOrderByCreatedAtDesc()
                : repository.findByTenantIdOrTenantIdIsNullOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> expired = new ArrayList<>();
        for (IgnoreRuleEntity e : all) {
            if (e.getExpiresAt() == null || !e.getExpiresAt().isBefore(now)) continue;
            expired.add(toView(e));
            repository.delete(e);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("expired", expired.size());
        out.put("rules", expired);
        out.put("notified", 0);
        if (notify && !expired.isEmpty()) {
            try {
                Map<String, Object> digest = new LinkedHashMap<>();
                digest.put("title", "Ignore rules expired");
                digest.put("expired", expired.size());
                digest.put("rules", expired.stream().limit(20).toList());
                Map<String, Object> sent = notificationChannelService.runDigest("ignore-expiry", digest);
                out.put("notified", sent.getOrDefault("sent", 0));
                out.put("notify", sent);
            } catch (Exception ex) {
                out.put("notifyError", ex.getMessage());
            }
        }
        auditService.record("IGNORE_EXPIRE_SWEEP", actor, "IgnoreRule", "batch",
                "expired=" + expired.size(), tenantId);
        out.put("cue", "Expired ignore rules removed — set notify=true for channel digest");
        return out;
    }

    /** Drop matching drafts in-place; returns ignored count. */
    public int apply(List<FindingDraft> findings, UUID tenantId, Path scanRoot) {
        if (findings == null || findings.isEmpty()) return 0;
        List<IgnoreRuleEntity> rules = new ArrayList<>(tenantId == null
                ? repository.findByTenantIdIsNullOrderByCreatedAtDesc()
                : repository.findByTenantIdOrTenantIdIsNullOrderByCreatedAtDesc(tenantId));
        Instant now = Instant.now();
        rules.removeIf(r -> r.getExpiresAt() != null && r.getExpiresAt().isBefore(now));
        String scopeHint = scanRoot == null ? "" : scanRoot.toAbsolutePath().toString();
        rules.removeIf(r -> !scopeApplies(r, scopeHint));
        rules.addAll(loadFileIgnores(scanRoot));
        if (rules.isEmpty()) return 0;
        int before = findings.size();
        findings.removeIf(d -> matches(d, rules));
        return before - findings.size();
    }

    private boolean scopeApplies(IgnoreRuleEntity r, String hint) {
        String type = r.getScopeType() == null ? "GLOBAL" : r.getScopeType().toUpperCase(Locale.ROOT);
        if ("GLOBAL".equals(type) || r.getScopeValue() == null || r.getScopeValue().isBlank()) return true;
        if (hint == null || hint.isBlank()) return true; // no context — apply
        return hint.toLowerCase(Locale.ROOT).contains(r.getScopeValue().toLowerCase(Locale.ROOT));
    }

    private IgnoreRuleEntity draftFromBody(Map<String, Object> body) {
        IgnoreRuleEntity e = new IgnoreRuleEntity();
        if (body != null && body.get("id") != null) {
            try {
                return repository.findById(UUID.fromString(String.valueOf(body.get("id"))))
                        .orElseGet(() -> fromFields(body, e));
            } catch (Exception ignored) {
            }
        }
        return fromFields(body, e);
    }

    private IgnoreRuleEntity fromFields(Map<String, Object> body, IgnoreRuleEntity e) {
        if (body == null || body.get("pattern") == null) {
            throw new IllegalArgumentException("pattern or id is required");
        }
        e.setKind(body.get("kind") == null ? "CVE" : String.valueOf(body.get("kind")).trim().toUpperCase(Locale.ROOT));
        e.setPattern(String.valueOf(body.get("pattern")).trim());
        e.setScopeType(normalizeScope(body.get("scopeType") == null ? body.get("scope") : body.get("scopeType")));
        if (body.get("scopeValue") != null) e.setScopeValue(String.valueOf(body.get("scopeValue")));
        return e;
    }

    private int previewMatchCount(IgnoreRuleEntity rule, Object scanIdObj) {
        List<FindingEntity> pool;
        if (scanIdObj != null) {
            try {
                pool = findingRepository.findByScanJobId(UUID.fromString(String.valueOf(scanIdObj)));
            } catch (Exception e) {
                pool = findingRepository.findTop200ByOrderByRiskScoreDesc();
            }
        } else {
            pool = findingRepository.findTop200ByOrderByRiskScoreDesc();
        }
        int n = 0;
        List<IgnoreRuleEntity> rules = List.of(rule);
        for (FindingEntity f : pool) {
            if (matchesEntity(f, rules)) n++;
        }
        return n;
    }

    private List<Map<String, Object>> sampleMatches(IgnoreRuleEntity rule, int limit) {
        List<Map<String, Object>> out = new ArrayList<>();
        List<IgnoreRuleEntity> rules = List.of(rule);
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (!matchesEntity(f, rules)) continue;
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", f.getId().toString());
            m.put("title", f.getTitle());
            m.put("cveId", f.getCveId());
            m.put("location", f.getLocation());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private boolean matchesEntity(FindingEntity f, List<IgnoreRuleEntity> rules) {
        FindingDraft d = new FindingDraft();
        d.setCveId(f.getCveId());
        d.setLocation(f.getLocation());
        d.setFingerprint(f.getFingerprint());
        d.setTitle(f.getTitle());
        return matches(d, rules);
    }

    private List<IgnoreRuleEntity> loadFileIgnores(Path scanRoot) {
        List<IgnoreRuleEntity> out = new ArrayList<>();
        if (scanRoot == null) return out;
        for (String name : List.of(".vulnscanignore", ".trivyignore")) {
            Path f = scanRoot.resolve(name);
            if (!Files.isRegularFile(f)) continue;
            try {
                for (String line : Files.readAllLines(f)) {
                    String t = line.strip();
                    if (t.isEmpty() || t.startsWith("#")) continue;
                    IgnoreRuleEntity e = new IgnoreRuleEntity();
                    e.setKind(t.toUpperCase(Locale.ROOT).startsWith("CVE-") ? "CVE" : "PATH");
                    e.setPattern(t);
                    e.setScopeType("GLOBAL");
                    out.add(e);
                }
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private boolean matches(FindingDraft d, List<IgnoreRuleEntity> rules) {
        String cve = d.getCveId() == null ? "" : d.getCveId();
        String loc = d.getLocation() == null ? "" : d.getLocation();
        String fp = d.getFingerprint() == null ? "" : d.getFingerprint();
        String title = d.getTitle() == null ? "" : d.getTitle();
        for (IgnoreRuleEntity r : rules) {
            String p = r.getPattern();
            if (p == null || p.isBlank()) continue;
            String kind = r.getKind() == null ? "CVE" : r.getKind().toUpperCase(Locale.ROOT);
            switch (kind) {
                case "CVE" -> {
                    if (!cve.isBlank() && (cve.equalsIgnoreCase(p) || cve.contains(p))) return true;
                    if (title.contains(p) || fp.contains(p)) return true;
                }
                case "PATH" -> {
                    if (loc.contains(p) || matchGlob(loc, p)) return true;
                }
                case "FINGERPRINT" -> {
                    if (fp.contains(p) || fp.equals(p)) return true;
                }
                case "TITLE" -> {
                    if (title.toLowerCase(Locale.ROOT).contains(p.toLowerCase(Locale.ROOT))) return true;
                }
                default -> {
                    if (cve.contains(p) || loc.contains(p) || fp.contains(p) || title.contains(p)) return true;
                }
            }
        }
        return false;
    }

    private static boolean matchGlob(String path, String pattern) {
        if (pattern.contains("*")) {
            String regex = pattern.replace(".", "\\.").replace("**", ".*").replace("*", "[^/]*");
            return path.matches(".*" + regex + ".*") || path.matches(regex);
        }
        return false;
    }

    private Map<String, Object> toView(IgnoreRuleEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("kind", e.getKind());
        m.put("pattern", e.getPattern());
        m.put("reason", e.getReason());
        m.put("justification", e.getJustification() != null ? e.getJustification() : e.getReason());
        m.put("scopeType", e.getScopeType() == null ? "GLOBAL" : e.getScopeType());
        m.put("scopeValue", e.getScopeValue());
        m.put("expiresAt", e.getExpiresAt() == null ? null : e.getExpiresAt().toString());
        boolean expired = e.getExpiresAt() != null && e.getExpiresAt().isBefore(Instant.now());
        m.put("expired", expired);
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("createdBy", e.getCreatedBy());
        return m;
    }

    private static String normalizeScope(Object raw) {
        if (raw == null) return "GLOBAL";
        String s = String.valueOf(raw).trim().toUpperCase(Locale.ROOT);
        if (s.isBlank() || "NULL".equals(s)) return "GLOBAL";
        if (s.startsWith("REPO")) return "REPO";
        if (s.startsWith("PROJ") || s.startsWith("APP")) return "PROJECT";
        return "GLOBAL";
    }

    private static String blankToNull(String s) {
        if (s == null || s.isBlank() || "null".equalsIgnoreCase(s)) return null;
        return s.trim();
    }
}
