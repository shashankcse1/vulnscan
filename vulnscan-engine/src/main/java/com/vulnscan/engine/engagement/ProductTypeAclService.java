package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.ProductTypeAclEvaluationEntity;
import com.vulnscan.core.entity.ProductTypeEntity;
import com.vulnscan.core.entity.ProductTypeMemberEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ProductTypeAclEvaluationRepository;
import com.vulnscan.core.repository.ProductTypeMemberRepository;
import com.vulnscan.core.repository.ProductTypeRepository;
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
 * Wave 95 — DefectDojo Product Type members / ACL evaluate lite (VIEWER|ANALYST|LEAD).
 * Advisory soft ACL; global AuthContext roles remain authoritative.
 */
@Service
public class ProductTypeAclService {

    private static final Set<String> ROLES = Set.of("VIEWER", "ANALYST", "LEAD");
    private static final Set<String> ACTIONS = Set.of("VIEW", "ANALYZE", "LEAD", "MANAGE");
    private static final String[][] DEFAULT_SEEDS = {
            {"appsec-lead", "LEAD"},
            {"security-analyst", "ANALYST"},
            {"developer", "VIEWER"}
    };

    private final ProductTypeRepository productTypeRepository;
    private final ProductTypeMemberRepository memberRepository;
    private final ProductTypeAclEvaluationRepository evaluationRepository;
    private final ApplicationRepository applicationRepository;
    private final AuditService auditService;
    private final ProductTypeSsoGroupService ssoGroupService;

    public ProductTypeAclService(ProductTypeRepository productTypeRepository,
                                 ProductTypeMemberRepository memberRepository,
                                 ProductTypeAclEvaluationRepository evaluationRepository,
                                 ApplicationRepository applicationRepository,
                                 AuditService auditService,
                                 ProductTypeSsoGroupService ssoGroupService) {
        this.productTypeRepository = productTypeRepository;
        this.memberRepository = memberRepository;
        this.evaluationRepository = evaluationRepository;
        this.applicationRepository = applicationRepository;
        this.auditService = auditService;
        this.ssoGroupService = ssoGroupService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listMembers(UUID productTypeId) {
        requireType(productTypeId);
        List<Map<String, Object>> items = memberRepository.findByProductTypeIdOrderByCreatedAtDesc(productTypeId)
                .stream().map(this::memberView).toList();
        return Map.of(
                "productTypeId", productTypeId.toString(),
                "count", items.size(),
                "items", items,
                "cue", "Product Type members — soft ACL (Wave 95); AuthContext remains authoritative");
    }

    @Transactional
    public Map<String, Object> addMember(UUID productTypeId, Map<String, Object> body, String actor) {
        requireType(productTypeId);
        String subject = str(body, "subject");
        if (subject == null || subject.isBlank()) throw new IllegalArgumentException("subject is required");
        String role = normalizeRole(str(body, "role"));
        ProductTypeMemberEntity e = memberRepository
                .findByProductTypeIdAndSubjectIgnoreCase(productTypeId, subject.trim())
                .orElseGet(ProductTypeMemberEntity::new);
        Instant now = Instant.now();
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setProductTypeId(productTypeId);
            e.setSubject(subject.trim());
            e.setCreatedAt(now);
            e.setCreatedBy(actor);
            e.setSource(str(body, "source") != null ? str(body, "source") : "MANUAL");
        }
        e.setRole(role);
        e.setUpdatedAt(now);
        memberRepository.save(e);
        auditService.record("PRODUCT_TYPE_MEMBER_UPSERT", actor, "ProductTypeMember",
                e.getId().toString(), e.getSubject() + "=" + e.getRole());
        Map<String, Object> out = memberView(e);
        out.put("cue", "Member upserted (soft ACL)");
        return out;
    }

    @Transactional
    public Map<String, Object> setRole(UUID productTypeId, UUID memberId, Map<String, Object> body, String actor) {
        ProductTypeMemberEntity e = memberRepository.findById(memberId)
                .orElseThrow(() -> new IllegalArgumentException("Member not found"));
        if (!productTypeId.equals(e.getProductTypeId())) {
            throw new IllegalArgumentException("Member not in product type");
        }
        e.setRole(normalizeRole(str(body, "role")));
        e.setUpdatedAt(Instant.now());
        memberRepository.save(e);
        auditService.record("PRODUCT_TYPE_MEMBER_ROLE", actor, "ProductTypeMember",
                e.getId().toString(), e.getSubject() + "=" + e.getRole());
        return memberView(e);
    }

    @Transactional
    public Map<String, Object> deleteMember(UUID productTypeId, UUID memberId, String actor) {
        ProductTypeMemberEntity e = memberRepository.findById(memberId)
                .orElseThrow(() -> new IllegalArgumentException("Member not found"));
        if (!productTypeId.equals(e.getProductTypeId())) {
            throw new IllegalArgumentException("Member not in product type");
        }
        String subject = e.getSubject();
        memberRepository.delete(e);
        auditService.record("PRODUCT_TYPE_MEMBER_DELETE", actor, "ProductTypeMember",
                memberId.toString(), subject);
        return Map.of(
                "deleted", true,
                "memberId", memberId.toString(),
                "subject", subject,
                "cue", "Member removed from Product Type ACL");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> effective(UUID applicationId, String subject) {
        ApplicationEntity app = applicationRepository.findById(applicationId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("applicationId", applicationId.toString());
        out.put("productTypeId", app.getProductTypeId() == null ? null : app.getProductTypeId().toString());
        out.put("subject", subject);
        if (app.getProductTypeId() == null || subject == null || subject.isBlank()) {
            out.put("role", null);
            out.put("allowed", false);
            out.put("cue", "No Product Type bind or subject — ACL open/deny cue only");
            return out;
        }
        ProductTypeMemberEntity m = memberRepository
                .findByProductTypeIdAndSubjectIgnoreCase(app.getProductTypeId(), subject.trim())
                .orElse(null);
        out.put("role", m == null ? null : m.getRole());
        out.put("allowed", m != null);
        out.put("canAnalyze", m != null && roleAtLeast(m.getRole(), "ANALYST"));
        out.put("canLead", m != null && roleAtLeast(m.getRole(), "LEAD"));
        out.put("cue", "Effective Product Type ACL cue — soft filter, not authz enforcement matrix");
        return out;
    }

    @Transactional
    public Map<String, Object> evaluate(UUID productTypeId, Map<String, Object> body, String actor) {
        ProductTypeEntity type = requireType(productTypeId);
        String subject = str(body, "subject");
        if (subject == null || subject.isBlank()) throw new IllegalArgumentException("subject is required");
        String action = normalizeAction(str(body, "action"));
        UUID applicationId = parseUuid(str(body, "applicationId"));
        List<String> groups = stringList(body == null ? null : body.get("groups"));

        ProductTypeMemberEntity m = memberRepository
                .findByProductTypeIdAndSubjectIgnoreCase(productTypeId, subject.trim())
                .orElse(null);
        String memberRole = m == null ? null : m.getRole();
        // Also honor materialized group:* SSO_GROUP members when subject is a group subject
        String groupRole = ssoGroupService.resolveGroupRole(productTypeId, groups);
        // If no groups[] presented, try subject as group:key membership
        if (groupRole == null && subject.trim().toLowerCase(Locale.ROOT).startsWith("group:")) {
            String key = subject.trim().substring("group:".length());
            groupRole = ssoGroupService.resolveGroupRole(productTypeId, List.of(key));
        }
        String matchedRole = higherRole(memberRole, groupRole);
        String matchedVia = matchedRole == null ? null
                : (rank(matchedRole) == rank(memberRole) && memberRole != null ? "MEMBER"
                : (groupRole != null && rank(matchedRole) == rank(groupRole) ? "SSO_GROUP" : "MEMBER"));
        boolean allow = matchedRole != null && roleAllows(matchedRole, action);
        String decision = allow ? "ALLOW" : "DENY";
        String detail = matchedRole == null
                ? "No membership or SSO group bind for subject on product type " + type.getName()
                : "role=" + matchedRole + " via=" + matchedVia + " action=" + action;

        ProductTypeAclEvaluationEntity ev = new ProductTypeAclEvaluationEntity();
        ev.setId(UUID.randomUUID());
        ev.setProductTypeId(productTypeId);
        ev.setApplicationId(applicationId);
        ev.setSubject(subject.trim());
        ev.setAction(action);
        ev.setDecision(decision);
        ev.setMatchedRole(matchedRole);
        ev.setDetail(detail);
        ev.setActor(actor);
        ev.setCreatedAt(Instant.now());
        evaluationRepository.save(ev);
        auditService.record("PRODUCT_TYPE_ACL_EVALUATE", actor, "ProductTypeAclEvaluation",
                ev.getId().toString(), decision + " " + subject + " " + action);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("evaluationId", ev.getId().toString());
        out.put("productTypeId", productTypeId.toString());
        out.put("productTypeName", type.getName());
        out.put("applicationId", applicationId == null ? null : applicationId.toString());
        out.put("subject", subject.trim());
        out.put("action", action);
        out.put("groups", groups);
        out.put("decision", decision);
        out.put("matchedRole", matchedRole);
        out.put("matchedVia", matchedVia);
        out.put("allowed", allow);
        out.put("detail", detail);
        out.put("cue", "Advisory ACL (+ SSO groups Wave 96) — AuthContext remains authoritative (not full DD authz / IdP SaaS)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID productTypeId) {
        ProductTypeEntity type = requireType(productTypeId);
        long members = memberRepository.countByProductTypeId(productTypeId);
        long evals = evaluationRepository.countByProductTypeId(productTypeId);
        long allows = evaluationRepository.countByProductTypeIdAndDecision(productTypeId, "ALLOW");
        long denies = evaluationRepository.countByProductTypeIdAndDecision(productTypeId, "DENY");
        Map<String, Long> byRole = new LinkedHashMap<>();
        for (String role : ROLES) byRole.put(role, 0L);
        for (ProductTypeMemberEntity m : memberRepository.findByProductTypeIdOrderByCreatedAtDesc(productTypeId)) {
            byRole.merge(m.getRole(), 1L, Long::sum);
        }
        long products = applicationRepository.findAll().stream()
                .filter(a -> productTypeId.equals(a.getProductTypeId()))
                .count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("productTypeId", productTypeId.toString());
        out.put("name", type.getName());
        out.put("members", members);
        out.put("byRole", byRole);
        out.put("productsBound", products);
        out.put("evaluations", evals);
        out.put("allows", allows);
        out.put("denies", denies);
        out.put("cue", "Product Type ACL summary — soft membership + evaluate audit");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID productTypeId, String format, int limit) {
        requireType(productTypeId);
        int lim = Math.min(Math.max(limit, 1), 500);
        List<ProductTypeMemberEntity> members = memberRepository
                .findByProductTypeIdOrderByCreatedAtDesc(productTypeId);
        if (members.size() > lim) members = members.subList(0, lim);
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("productTypeId", productTypeId.toString());
        out.put("format", fmt);
        out.put("count", members.size());
        if ("csv".equals(fmt)) {
            StringBuilder sb = new StringBuilder("id,subject,role,source,createdAt\n");
            for (ProductTypeMemberEntity m : members) {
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
        out.put("cue", "ACL member export — not full DD authorization dump");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> evaluations(UUID productTypeId, int limit) {
        requireType(productTypeId);
        int lim = Math.min(Math.max(limit, 1), 100);
        List<ProductTypeAclEvaluationEntity> rows =
                evaluationRepository.findTop100ByProductTypeIdOrderByCreatedAtDesc(productTypeId);
        if (rows.size() > lim) rows = rows.subList(0, lim);
        return Map.of(
                "productTypeId", productTypeId.toString(),
                "count", rows.size(),
                "items", rows.stream().map(this::evalView).toList(),
                "cue", "Recent ACL evaluate audit (append-only)");
    }

    @Transactional
    public Map<String, Object> seed(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        UUID onlyType = parseUuid(str(body, "productTypeId"));

        List<ProductTypeEntity> types;
        if (onlyType != null) {
            types = List.of(requireType(onlyType));
        } else {
            types = productTypeRepository.findAll();
            if (tenantId != null) {
                types = types.stream()
                        .filter(t -> tenantId.equals(t.getTenantId()) || t.getTenantId() == null)
                        .toList();
            }
        }

        int upserted = 0;
        int skipped = 0;
        List<Map<String, Object>> planned = new ArrayList<>();
        Instant now = Instant.now();
        for (ProductTypeEntity t : types) {
            for (String[] s : DEFAULT_SEEDS) {
                Map<String, Object> plan = new LinkedHashMap<>();
                plan.put("productTypeId", t.getId().toString());
                plan.put("subject", s[0]);
                plan.put("role", s[1]);
                planned.add(plan);
                if (dryRun) continue;
                var existing = memberRepository.findByProductTypeIdAndSubjectIgnoreCase(t.getId(), s[0]);
                if (existing.isPresent() && !forceSeed) {
                    skipped++;
                    continue;
                }
                ProductTypeMemberEntity e = existing.orElseGet(ProductTypeMemberEntity::new);
                if (e.getId() == null) {
                    e.setId(UUID.randomUUID());
                    e.setProductTypeId(t.getId());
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
        auditService.record("PRODUCT_TYPE_ACL_SEED", actor, "ProductTypeMember", "seed",
                "upserted=" + (dryRun ? planned.size() : upserted) + " skipped=" + skipped, tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? planned.size() : upserted);
        out.put("skipped", dryRun ? 0 : skipped);
        out.put("planned", planned.size() > 30 ? planned.subList(0, 30) : planned);
        out.put("cue", "Seeded Product Type ACL members (appsec-lead/security-analyst/developer)");
        return out;
    }

    private ProductTypeEntity requireType(UUID id) {
        return productTypeRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
    }

    private Map<String, Object> memberView(ProductTypeMemberEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("productTypeId", e.getProductTypeId().toString());
        m.put("subject", e.getSubject());
        m.put("role", e.getRole());
        m.put("source", e.getSource());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private Map<String, Object> evalView(ProductTypeAclEvaluationEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("productTypeId", e.getProductTypeId() == null ? null : e.getProductTypeId().toString());
        m.put("applicationId", e.getApplicationId() == null ? null : e.getApplicationId().toString());
        m.put("subject", e.getSubject());
        m.put("action", e.getAction());
        m.put("decision", e.getDecision());
        m.put("matchedRole", e.getMatchedRole());
        m.put("detail", e.getDetail());
        m.put("actor", e.getActor());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private static boolean roleAllows(String role, String action) {
        return switch (action) {
            case "VIEW" -> roleAtLeast(role, "VIEWER");
            case "ANALYZE" -> roleAtLeast(role, "ANALYST");
            case "LEAD", "MANAGE" -> roleAtLeast(role, "LEAD");
            default -> false;
        };
    }

    private static boolean roleAtLeast(String role, String min) {
        int r = rank(role);
        int m = rank(min);
        return r >= m && r > 0;
    }

    private static String higherRole(String a, String b) {
        return rank(a) >= rank(b) ? a : b;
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

    @SuppressWarnings("unchecked")
    private static List<String> stringList(Object raw) {
        if (raw == null) return List.of();
        if (raw instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) {
                if (o != null && !String.valueOf(o).isBlank()) out.add(String.valueOf(o).trim());
            }
            return out;
        }
        String s = String.valueOf(raw).trim();
        if (s.isEmpty()) return List.of();
        return List.of(s.split("\\s*,\\s*"));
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
        if (!ACTIONS.contains(a)) throw new IllegalArgumentException("action must be VIEW|ANALYZE|LEAD|MANAGE");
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
