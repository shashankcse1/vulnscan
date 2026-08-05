package com.vulnscan.engine.integrations;

import com.vulnscan.core.entity.FaradayWorkspaceAclEvaluationEntity;
import com.vulnscan.core.entity.FaradayWorkspaceEntity;
import com.vulnscan.core.entity.FaradayWorkspaceMemberEntity;
import com.vulnscan.core.repository.FaradayWorkspaceAclEvaluationRepository;
import com.vulnscan.core.repository.FaradayWorkspaceMemberRepository;
import com.vulnscan.core.repository.FaradayWorkspaceRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Wave 97 — Faraday workspace members / ACL evaluate lite.
 * Advisory soft ACL; AuthContext remains authoritative.
 * Not full Faraday multi-tenant RBAC / bidirectional finding SaaS.
 */
@Service
public class FaradayWorkspaceAclService {

    private static final Set<String> ROLES = Set.of("VIEWER", "ANALYST", "LEAD");
    private static final Set<String> ACTIONS = Set.of("VIEW", "ANALYZE", "EXPORT", "MANAGE");
    private static final String[][] DEFAULT_SEEDS = {
            {"faraday-lead", "LEAD"},
            {"pentester", "ANALYST"},
            {"observer", "VIEWER"}
    };

    private final FaradayWorkspaceRepository workspaceRepository;
    private final FaradayWorkspaceMemberRepository memberRepository;
    private final FaradayWorkspaceAclEvaluationRepository evaluationRepository;
    private final AuditService auditService;

    public FaradayWorkspaceAclService(FaradayWorkspaceRepository workspaceRepository,
                                      FaradayWorkspaceMemberRepository memberRepository,
                                      FaradayWorkspaceAclEvaluationRepository evaluationRepository,
                                      AuditService auditService) {
        this.workspaceRepository = workspaceRepository;
        this.memberRepository = memberRepository;
        this.evaluationRepository = evaluationRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listMembers(UUID workspaceId) {
        FaradayWorkspaceEntity ws = requireWorkspace(workspaceId);
        List<Map<String, Object>> items = memberRepository.findByWorkspaceIdOrderByCreatedAtDesc(workspaceId)
                .stream().map(this::memberView).toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("workspaceId", workspaceId.toString());
        out.put("workspaceName", ws.getName());
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Faraday workspace members — soft ACL (Wave 97); AuthContext remains authoritative");
        return out;
    }

    @Transactional
    public Map<String, Object> addMember(UUID workspaceId, Map<String, Object> body, String actor) {
        requireWorkspace(workspaceId);
        String subject = str(body, "subject");
        if (subject == null || subject.isBlank()) throw new IllegalArgumentException("subject is required");
        String role = normalizeRole(str(body, "role"));
        FaradayWorkspaceMemberEntity e = memberRepository
                .findByWorkspaceIdAndSubjectIgnoreCase(workspaceId, subject.trim())
                .orElseGet(FaradayWorkspaceMemberEntity::new);
        Instant now = Instant.now();
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setWorkspaceId(workspaceId);
            e.setSubject(subject.trim());
            e.setCreatedAt(now);
            e.setCreatedBy(actor);
            e.setSource(str(body, "source") != null ? str(body, "source") : "MANUAL");
        }
        e.setRole(role);
        e.setUpdatedAt(now);
        memberRepository.save(e);
        auditService.record("FARADAY_WS_MEMBER_UPSERT", actor, "FaradayWorkspaceMember",
                e.getId().toString(), e.getSubject() + "=" + e.getRole());
        Map<String, Object> out = memberView(e);
        out.put("cue", "Workspace member upserted (soft ACL)");
        return out;
    }

    @Transactional
    public Map<String, Object> setRole(UUID workspaceId, UUID memberId, Map<String, Object> body, String actor) {
        FaradayWorkspaceMemberEntity e = memberRepository.findById(memberId)
                .orElseThrow(() -> new IllegalArgumentException("Member not found"));
        if (!workspaceId.equals(e.getWorkspaceId())) {
            throw new IllegalArgumentException("Member not in workspace");
        }
        e.setRole(normalizeRole(str(body, "role")));
        e.setUpdatedAt(Instant.now());
        memberRepository.save(e);
        auditService.record("FARADAY_WS_MEMBER_ROLE", actor, "FaradayWorkspaceMember",
                e.getId().toString(), e.getSubject() + "=" + e.getRole());
        return memberView(e);
    }

    @Transactional
    public Map<String, Object> deleteMember(UUID workspaceId, UUID memberId, String actor) {
        FaradayWorkspaceMemberEntity e = memberRepository.findById(memberId)
                .orElseThrow(() -> new IllegalArgumentException("Member not found"));
        if (!workspaceId.equals(e.getWorkspaceId())) {
            throw new IllegalArgumentException("Member not in workspace");
        }
        String subject = e.getSubject();
        memberRepository.delete(e);
        auditService.record("FARADAY_WS_MEMBER_DELETE", actor, "FaradayWorkspaceMember",
                memberId.toString(), subject);
        return Map.of("deleted", true, "memberId", memberId.toString(), "subject", subject,
                "cue", "Member removed from Faraday workspace ACL");
    }

    @Transactional
    public Map<String, Object> evaluate(UUID workspaceId, Map<String, Object> body, String actor) {
        FaradayWorkspaceEntity ws = requireWorkspace(workspaceId);
        String subject = str(body, "subject");
        if (subject == null || subject.isBlank()) throw new IllegalArgumentException("subject is required");
        String action = normalizeAction(str(body, "action"));

        FaradayWorkspaceMemberEntity m = memberRepository
                .findByWorkspaceIdAndSubjectIgnoreCase(workspaceId, subject.trim())
                .orElse(null);
        String matchedRole = m == null ? null : m.getRole();
        boolean allow = matchedRole != null && roleAllows(matchedRole, action);
        String decision = allow ? "ALLOW" : "DENY";
        String detail = matchedRole == null
                ? "No membership for subject on workspace " + ws.getName()
                : "role=" + matchedRole + " action=" + action;

        FaradayWorkspaceAclEvaluationEntity ev = new FaradayWorkspaceAclEvaluationEntity();
        ev.setId(UUID.randomUUID());
        ev.setWorkspaceId(workspaceId);
        ev.setSubject(subject.trim());
        ev.setAction(action);
        ev.setDecision(decision);
        ev.setMatchedRole(matchedRole);
        ev.setDetail(detail);
        ev.setActor(actor);
        ev.setCreatedAt(Instant.now());
        evaluationRepository.save(ev);
        auditService.record("FARADAY_WS_ACL_EVALUATE", actor, "FaradayWorkspaceAclEvaluation",
                ev.getId().toString(), decision + " " + subject + " " + action);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluationId", ev.getId().toString());
        out.put("workspaceId", workspaceId.toString());
        out.put("workspaceName", ws.getName());
        out.put("subject", subject.trim());
        out.put("action", action);
        out.put("decision", decision);
        out.put("matchedRole", matchedRole);
        out.put("allowed", allow);
        out.put("detail", detail);
        out.put("cue", "Advisory Faraday workspace ACL — AuthContext remains authoritative (not full Faraday RBAC SaaS)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<FaradayWorkspaceEntity> workspaces = workspacesFor(tenantId);
        long members = 0;
        long withAcl = 0;
        Map<String, Long> byRole = new LinkedHashMap<>();
        for (String r : ROLES) byRole.put(r, 0L);
        for (FaradayWorkspaceEntity ws : workspaces) {
            long c = memberRepository.countByWorkspaceId(ws.getId());
            members += c;
            if (c > 0) withAcl++;
            for (FaradayWorkspaceMemberEntity m :
                    memberRepository.findByWorkspaceIdOrderByCreatedAtDesc(ws.getId())) {
                byRole.merge(m.getRole(), 1L, Long::sum);
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("workspaces", workspaces.size());
        out.put("withAcl", withAcl);
        out.put("members", members);
        out.put("byRole", byRole);
        out.put("cue", "Faraday workspace ACL summary — soft membership cues");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> workspaceSummary(UUID workspaceId) {
        FaradayWorkspaceEntity ws = requireWorkspace(workspaceId);
        long members = memberRepository.countByWorkspaceId(workspaceId);
        long evals = evaluationRepository.countByWorkspaceId(workspaceId);
        long allows = evaluationRepository.countByWorkspaceIdAndDecision(workspaceId, "ALLOW");
        long denies = evaluationRepository.countByWorkspaceIdAndDecision(workspaceId, "DENY");
        Map<String, Long> byRole = new LinkedHashMap<>();
        for (String r : ROLES) byRole.put(r, 0L);
        for (FaradayWorkspaceMemberEntity m :
                memberRepository.findByWorkspaceIdOrderByCreatedAtDesc(workspaceId)) {
            byRole.merge(m.getRole(), 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("workspaceId", workspaceId.toString());
        out.put("name", ws.getName());
        out.put("members", members);
        out.put("byRole", byRole);
        out.put("evaluations", evals);
        out.put("allows", allows);
        out.put("denies", denies);
        out.put("cue", "Per-workspace Faraday ACL summary");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID workspaceId, String format, int limit) {
        requireWorkspace(workspaceId);
        int lim = Math.min(Math.max(limit, 1), 500);
        List<FaradayWorkspaceMemberEntity> members =
                memberRepository.findByWorkspaceIdOrderByCreatedAtDesc(workspaceId);
        if (members.size() > lim) members = members.subList(0, lim);
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("workspaceId", workspaceId.toString());
        out.put("format", fmt);
        out.put("count", members.size());
        if ("csv".equals(fmt)) {
            StringBuilder sb = new StringBuilder("id,subject,role,source,createdAt\n");
            for (FaradayWorkspaceMemberEntity m : members) {
                sb.append(m.getId()).append(',')
                        .append(csv(m.getSubject())).append(',')
                        .append(csv(m.getRole())).append(',')
                        .append(csv(m.getSource())).append(',')
                        .append(m.getCreatedAt() == null ? "" : m.getCreatedAt()).append('\n');
            }
            out.put("csv", sb.toString());
        } else {
            out.put("items", members.stream().map(this::memberView).toList());
        }
        out.put("cue", "Faraday workspace ACL export — not full Faraday authz dump");
        return out;
    }

    @Transactional
    public Map<String, Object> seed(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        UUID onlyWs = parseUuid(str(body, "workspaceId"));

        List<FaradayWorkspaceEntity> workspaces;
        if (onlyWs != null) {
            workspaces = List.of(requireWorkspace(onlyWs));
        } else {
            workspaces = workspacesFor(tenantId);
        }

        int upserted = 0;
        int skipped = 0;
        List<Map<String, Object>> planned = new ArrayList<>();
        Instant now = Instant.now();
        for (FaradayWorkspaceEntity ws : workspaces) {
            for (String[] s : DEFAULT_SEEDS) {
                Map<String, Object> plan = new LinkedHashMap<>();
                plan.put("workspaceId", ws.getId().toString());
                plan.put("subject", s[0]);
                plan.put("role", s[1]);
                planned.add(plan);
                if (dryRun) continue;
                var existing = memberRepository.findByWorkspaceIdAndSubjectIgnoreCase(ws.getId(), s[0]);
                if (existing.isPresent() && !forceSeed) {
                    skipped++;
                    continue;
                }
                FaradayWorkspaceMemberEntity e = existing.orElseGet(FaradayWorkspaceMemberEntity::new);
                if (e.getId() == null) {
                    e.setId(UUID.randomUUID());
                    e.setWorkspaceId(ws.getId());
                    e.setSubject(s[0]);
                    e.setCreatedAt(now);
                    e.setCreatedBy(actor);
                }
                e.setRole(s[1]);
                e.setSource("SEED");
                e.setUpdatedAt(now);
                memberRepository.save(e);
                upserted++;
            }
        }
        auditService.record("FARADAY_WS_ACL_SEED", actor, "FaradayWorkspaceMember", "seed",
                "upserted=" + (dryRun ? planned.size() : upserted) + " skipped=" + skipped, tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? planned.size() : upserted);
        out.put("skipped", dryRun ? 0 : skipped);
        out.put("planned", planned.size() > 30 ? planned.subList(0, 30) : planned);
        out.put("cue", "Seeded Faraday workspace ACL (faraday-lead/pentester/observer)");
        return out;
    }

    private List<FaradayWorkspaceEntity> workspacesFor(UUID tenantId) {
        if (tenantId == null) return workspaceRepository.findAllByOrderByNameAsc();
        List<FaradayWorkspaceEntity> scoped = workspaceRepository.findByTenantIdOrderByNameAsc(tenantId);
        return scoped.isEmpty() ? workspaceRepository.findAllByOrderByNameAsc() : scoped;
    }

    private FaradayWorkspaceEntity requireWorkspace(UUID id) {
        return workspaceRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Workspace not found"));
    }

    private Map<String, Object> memberView(FaradayWorkspaceMemberEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("workspaceId", e.getWorkspaceId().toString());
        m.put("subject", e.getSubject());
        m.put("role", e.getRole());
        m.put("source", e.getSource());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private static boolean roleAllows(String role, String action) {
        return switch (action) {
            case "VIEW" -> roleAtLeast(role, "VIEWER");
            case "ANALYZE", "EXPORT" -> roleAtLeast(role, "ANALYST");
            case "MANAGE" -> roleAtLeast(role, "LEAD");
            default -> false;
        };
    }

    private static boolean roleAtLeast(String role, String min) {
        return rank(role) >= rank(min) && rank(role) > 0;
    }

    private static int rank(String role) {
        if (role == null) return 0;
        return switch (role.toUpperCase(Locale.ROOT)) {
            case "VIEWER" -> 1;
            case "ANALYST" -> 2;
            case "LEAD" -> 3;
            default -> 0;
        };
    }

    private static String normalizeRole(String role) {
        if (role == null || role.isBlank()) return "VIEWER";
        String r = role.trim().toUpperCase(Locale.ROOT);
        if (!ROLES.contains(r)) throw new IllegalArgumentException("role must be VIEWER|ANALYST|LEAD");
        return r;
    }

    private static String normalizeAction(String action) {
        if (action == null || action.isBlank()) return "VIEW";
        String a = action.trim().toUpperCase(Locale.ROOT);
        if (!ACTIONS.contains(a)) throw new IllegalArgumentException("action must be VIEW|ANALYZE|EXPORT|MANAGE");
        return a;
    }

    private static UUID parseUuid(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return UUID.fromString(s.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid UUID: " + s);
        }
    }

    private static String csv(String s) {
        if (s == null) return "";
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    private static String str(Map<String, Object> body, String key) {
        if (body == null || body.get(key) == null) return null;
        String s = String.valueOf(body.get(key)).trim();
        return s.isEmpty() || "null".equals(s) ? null : s;
    }
}
