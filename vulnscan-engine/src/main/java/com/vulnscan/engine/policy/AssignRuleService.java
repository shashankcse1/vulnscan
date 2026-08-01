package com.vulnscan.engine.policy;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.AssignRuleEntity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.AssignRuleRepository;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 38 — DefectDojo/Snyk-style auto-assignment rules.
 */
@Service
public class AssignRuleService {

    private final AssignRuleRepository repository;
    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public AssignRuleService(AssignRuleRepository repository,
                             FindingRepository findingRepository,
                             AuditService auditService) {
        this.repository = repository;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    public List<Map<String, Object>> list(UUID tenantId) {
        return rules(tenantId).stream().map(this::toView).toList();
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("assignee") == null || String.valueOf(body.get("assignee")).isBlank()) {
            throw new IllegalArgumentException("assignee is required");
        }
        AssignRuleEntity e = new AssignRuleEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(body.get("name") == null ? "rule-" + e.getId().toString().substring(0, 8)
                : String.valueOf(body.get("name")).trim());
        e.setAssignee(String.valueOf(body.get("assignee")).trim());
        if (body.get("matchSeverity") != null) {
            e.setMatchSeverity(String.valueOf(body.get("matchSeverity")).trim().toUpperCase(Locale.ROOT));
        }
        if (body.get("matchCategory") != null) {
            e.setMatchCategory(String.valueOf(body.get("matchCategory")).trim().toUpperCase(Locale.ROOT));
        }
        if (body.get("matchKev") != null) {
            e.setMatchKev(Boolean.parseBoolean(String.valueOf(body.get("matchKev"))));
        }
        if (body.get("matchUnassigned") != null) {
            e.setMatchUnassigned(Boolean.parseBoolean(String.valueOf(body.get("matchUnassigned"))));
        }
        if (body.get("priority") instanceof Number n) e.setPriority(n.intValue());
        e.setEnabled(body.get("enabled") == null || Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
        e.setCreatedAt(Instant.now());
        e.setCreatedBy(actor);
        repository.save(e);
        auditService.record("ASSIGN_RULE_CREATED", actor, "AssignRule", e.getId().toString(),
                e.getAssignee(), tenantId);
        Map<String, Object> out = toView(e);
        out.put("cue", "Auto-assignment rule — applied via POST /cnapp/program/auto-triage/apply");
        return out;
    }

    @Transactional
    public Map<String, Object> delete(UUID id, String actor) {
        AssignRuleEntity e = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Assign rule not found"));
        repository.delete(e);
        auditService.record("ASSIGN_RULE_DELETED", actor, "AssignRule", id.toString(), e.getName(), e.getTenantId());
        return Map.of("deleted", true, "id", id.toString());
    }

    /** Wave 43 — built-in assignment rule templates (install via POST .../templates/{id}). */
    public Map<String, Object> templates() {
        List<Map<String, Object>> items = List.of(
                template("kev-security", "KEV → security-oncall", "security-oncall",
                        null, null, true, true, 10),
                template("critical-unassigned", "CRITICAL unassigned → appsec", "appsec",
                        "CRITICAL", null, null, true, 20),
                template("secrets-owners", "SECRETS → secrets-owners", "secrets-owners",
                        null, "SECRET", null, true, 30),
                template("sca-platform", "SCA → platform-eng", "platform-eng",
                        null, "SCA", null, true, 40),
                template("high-public", "HIGH → triage-queue", "triage-queue",
                        "HIGH", null, null, true, 50)
        );
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("templates", items);
        out.put("cue", "Assign-rule templates — POST /policies/assign-rules/templates/{id} to install");
        return out;
    }

    @Transactional
    public Map<String, Object> installTemplate(String templateId, Map<String, Object> body,
                                               UUID tenantId, String actor) {
        Map<String, Object> catalog = templates();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = (List<Map<String, Object>>) catalog.get("templates");
        Map<String, Object> tmpl = items.stream()
                .filter(t -> templateId.equals(t.get("id")))
                .findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown template: " + templateId));
        Map<String, Object> createBody = new LinkedHashMap<>(tmpl);
        createBody.remove("id");
        createBody.remove("description");
        if (body != null && body.get("assignee") != null) {
            createBody.put("assignee", body.get("assignee"));
        }
        if (body != null && body.get("name") != null) {
            createBody.put("name", body.get("name"));
        }
        Map<String, Object> created = create(createBody, tenantId, actor);
        created.put("templateId", templateId);
        created.put("cue", "Installed assign-rule template " + templateId);
        return created;
    }

    private static Map<String, Object> template(String id, String description, String assignee,
                                                String severity, String category, Boolean kev,
                                                boolean unassigned, int priority) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", id);
        m.put("description", description);
        m.put("name", description);
        m.put("assignee", assignee);
        m.put("matchSeverity", severity);
        m.put("matchCategory", category);
        m.put("matchKev", kev);
        m.put("matchUnassigned", unassigned);
        m.put("priority", priority);
        m.put("enabled", true);
        return m;
    }

    /**
     * Apply rules (and optional heuristic ASSIGN_OWNER suggestions) to open findings.
     * dryRun default true.
     */
    @Transactional
    public Map<String, Object> apply(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        int limit = 50;
        if (body != null && body.get("limit") instanceof Number n) {
            limit = Math.max(1, Math.min(n.intValue(), 200));
        }
        String defaultAssignee = body == null || body.get("defaultAssignee") == null
                ? null : String.valueOf(body.get("defaultAssignee")).trim();

        List<AssignRuleEntity> rules = rules(tenantId).stream()
                .filter(AssignRuleEntity::isEnabled)
                .sorted(Comparator.comparingInt(AssignRuleEntity::getPriority))
                .toList();

        List<FindingEntity> open = findingRepository.findAll().stream()
                .filter(f -> tenantId == null || tenantId.equals(f.getTenantId()) || f.getTenantId() == null)
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .sorted(Comparator.comparingInt(FindingEntity::getRiskScore).reversed())
                .limit(500)
                .toList();

        List<Map<String, Object>> planned = new ArrayList<>();
        int applied = 0;
        for (FindingEntity f : open) {
            if (planned.size() >= limit) break;
            String assignee = matchAssignee(f, rules);
            if (assignee == null && defaultAssignee != null && !defaultAssignee.isBlank()
                    && (f.getAssignee() == null || f.getAssignee().isBlank())) {
                assignee = defaultAssignee;
            }
            if (assignee == null) continue;
            if (assignee.equals(f.getAssignee())) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("findingId", f.getId().toString());
            row.put("title", f.getTitle());
            row.put("from", f.getAssignee());
            row.put("to", assignee);
            row.put("dryRun", dryRun);
            if (!dryRun) {
                f.setAssignee(assignee);
                f.setOwnerHint("auto-rule → " + assignee);
                findingRepository.save(f);
                applied++;
            }
            planned.add(row);
        }
        if (!dryRun) {
            auditService.record("AUTO_ASSIGN_APPLY", actor, "Finding", "bulk",
                    "applied=" + applied, tenantId);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("planned", planned.size());
        out.put("applied", applied);
        out.put("items", planned);
        out.put("cue", "Auto-assignment apply — dryRun default; set dryRun=false to mutate");
        return out;
    }

    private String matchAssignee(FindingEntity f, List<AssignRuleEntity> rules) {
        for (AssignRuleEntity r : rules) {
            if (r.isMatchUnassigned() && f.getAssignee() != null && !f.getAssignee().isBlank()) continue;
            if (r.getMatchSeverity() != null && !r.getMatchSeverity().isBlank()) {
                if (f.getSeverity() == null || !f.getSeverity().name().equalsIgnoreCase(r.getMatchSeverity())) {
                    continue;
                }
            }
            if (r.getMatchCategory() != null && !r.getMatchCategory().isBlank()) {
                if (f.getCategory() == null || !f.getCategory().name().equalsIgnoreCase(r.getMatchCategory())) {
                    continue;
                }
            }
            if (Boolean.TRUE.equals(r.getMatchKev()) && !f.isKev()) continue;
            if (Boolean.FALSE.equals(r.getMatchKev()) && f.isKev()) continue;
            return r.getAssignee();
        }
        return null;
    }

    private List<AssignRuleEntity> rules(UUID tenantId) {
        if (tenantId == null) return repository.findByTenantIdIsNullOrderByPriorityAscCreatedAtAsc();
        return repository.findByTenantIdOrTenantIdIsNullOrderByPriorityAscCreatedAtAsc(tenantId);
    }

    private Map<String, Object> toView(AssignRuleEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("name", e.getName());
        m.put("assignee", e.getAssignee());
        m.put("matchSeverity", e.getMatchSeverity());
        m.put("matchCategory", e.getMatchCategory());
        m.put("matchKev", e.getMatchKev());
        m.put("matchUnassigned", e.isMatchUnassigned());
        m.put("priority", e.getPriority());
        m.put("enabled", e.isEnabled());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }
}
