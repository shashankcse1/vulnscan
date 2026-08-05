package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.ProductTypeEntity;
import com.vulnscan.core.entity.ProductTypeMemberEntity;
import com.vulnscan.core.entity.SsoGroupCatalogEntity;
import com.vulnscan.core.entity.SsoGroupProductTypeBindingEntity;
import com.vulnscan.core.entity.SsoGroupSyncRunEntity;
import com.vulnscan.core.repository.ProductTypeMemberRepository;
import com.vulnscan.core.repository.ProductTypeRepository;
import com.vulnscan.core.repository.SsoGroupCatalogRepository;
import com.vulnscan.core.repository.SsoGroupProductTypeBindingRepository;
import com.vulnscan.core.repository.SsoGroupSyncRunRepository;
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
 * Wave 96 — Product Type SSO group → ACL bind lite.
 * Catalog/bind/apply materializes product_type_members with source=SSO_GROUP.
 * Not a full OIDC IdP / user directory / federation broker.
 */
@Service
public class ProductTypeSsoGroupService {

    private static final Set<String> ROLES = Set.of("VIEWER", "ANALYST", "LEAD");
    private static final String MEMBER_SOURCE = "SSO_GROUP";
    private static final String DEFAULT_ISSUER = "https://idp.lab.vulnscan.local/realms/vulnscan";

    private static final String[][] SEED_GROUPS = {
            {"eng-appsec", "AppSec Engineers", "LEAD"},
            {"sec-analysts", "Security Analysts", "ANALYST"},
            {"dev-platform", "Platform Developers", "VIEWER"}
    };

    private final SsoGroupCatalogRepository catalogRepository;
    private final SsoGroupProductTypeBindingRepository bindingRepository;
    private final SsoGroupSyncRunRepository runRepository;
    private final ProductTypeRepository productTypeRepository;
    private final ProductTypeMemberRepository memberRepository;
    private final AuditService auditService;

    public ProductTypeSsoGroupService(SsoGroupCatalogRepository catalogRepository,
                                      SsoGroupProductTypeBindingRepository bindingRepository,
                                      SsoGroupSyncRunRepository runRepository,
                                      ProductTypeRepository productTypeRepository,
                                      ProductTypeMemberRepository memberRepository,
                                      AuditService auditService) {
        this.catalogRepository = catalogRepository;
        this.bindingRepository = bindingRepository;
        this.runRepository = runRepository;
        this.productTypeRepository = productTypeRepository;
        this.memberRepository = memberRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, int limit) {
        int lim = Math.min(Math.max(limit, 1), 200);
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SsoGroupCatalogEntity g : catalogFor(tenantId)) {
            if (needle != null
                    && !g.getGroupKey().toLowerCase(Locale.ROOT).contains(needle)
                    && (g.getDisplayName() == null
                    || !g.getDisplayName().toLowerCase(Locale.ROOT).contains(needle))) {
                continue;
            }
            items.add(groupView(g));
            if (items.size() >= lim) break;
        }
        return Map.of(
                "count", items.size(),
                "items", items,
                "cue", "SSO group catalog cue (Wave 96) — not IdP admin / user directory");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<SsoGroupCatalogEntity> groups = catalogFor(tenantId);
        long bindings = bindingRepository.count();
        long ssoMembers = memberRepository.countBySource(MEMBER_SOURCE);
        Map<String, Long> byProtocol = new LinkedHashMap<>();
        for (SsoGroupCatalogEntity g : groups) {
            byProtocol.merge(g.getProtocol() == null ? "UNKNOWN" : g.getProtocol(), 1L, Long::sum);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("groups", groups.size());
        out.put("bindings", bindings);
        out.put("ssoGroupMembers", ssoMembers);
        out.put("byProtocol", byProtocol);
        out.put("cue", "SSO group → Product Type ACL summary — advisory soft ACL");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        boolean autoBind = body == null || body.get("autoBind") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoBind")));
        String issuer = str(body, "issuer");
        if (issuer == null) issuer = DEFAULT_ISSUER;
        String protocol = str(body, "protocol");
        if (protocol == null) protocol = "OIDC";

        int upserted = 0;
        int bound = 0;
        Instant now = Instant.now();
        List<Map<String, Object>> planned = new ArrayList<>();

        if (forceSeed || catalogRepository.count() == 0) {
            for (String[] row : SEED_GROUPS) {
                Map<String, Object> plan = new LinkedHashMap<>();
                plan.put("groupKey", row[0]);
                plan.put("displayName", row[1]);
                plan.put("suggestedRole", row[2]);
                planned.add(plan);
                if (dryRun) continue;
                SsoGroupCatalogEntity g = upsertGroup(tenantId, row[0], row[1], issuer, protocol, "SEED", now);
                upserted++;
                if (autoBind) {
                    bound += autoBindGroup(g, row[2], tenantId, actor, now);
                }
            }
        } else {
            // Claim cue path: accept groups[] from body (session/claim derived, not IdP admin API)
            List<String> claimGroups = stringList(body == null ? null : body.get("groups"));
            for (String key : claimGroups) {
                Map<String, Object> plan = new LinkedHashMap<>();
                plan.put("groupKey", key);
                plan.put("source", "CLAIM");
                planned.add(plan);
                if (dryRun) continue;
                upsertGroup(tenantId, key, key, issuer, protocol, "CLAIM", now);
                upserted++;
            }
        }

        recordRun(tenantId, forceSeed ? "sync-forceSeed" : "sync-claim", dryRun, upserted, bound, 0,
                "planned=" + planned.size(), actor);
        auditService.record("SSO_GROUP_SYNC", actor, "SsoGroupCatalog", "sync",
                "upserted=" + upserted + " bound=" + bound, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", forceSeed ? "groups-forceSeed" : "groups-claim");
        out.put("dryRun", dryRun);
        out.put("upserted", dryRun ? planned.size() : upserted);
        out.put("bound", dryRun ? 0 : bound);
        out.put("planned", planned.size() > 20 ? planned.subList(0, 20) : planned);
        out.put("cue", "Synced SSO group catalog — claim/seed cue only, not IdP directory sync SaaS");
        return out;
    }

    @Transactional
    public Map<String, Object> bind(UUID productTypeId, Map<String, Object> body, String actor) {
        requireType(productTypeId);
        String groupKey = str(body, "groupKey");
        UUID groupId = parseUuid(str(body, "groupCatalogId"));
        SsoGroupCatalogEntity g;
        if (groupId != null) {
            g = catalogRepository.findById(groupId)
                    .orElseThrow(() -> new IllegalArgumentException("SSO group not found"));
        } else if (groupKey != null) {
            g = catalogRepository.findByGroupKeyIgnoreCase(groupKey)
                    .orElseThrow(() -> new IllegalArgumentException("SSO group not found: " + groupKey));
        } else {
            throw new IllegalArgumentException("groupKey or groupCatalogId is required");
        }
        String role = normalizeRole(str(body, "role"));
        SsoGroupProductTypeBindingEntity b = bindingRepository
                .findByProductTypeIdAndGroupCatalogId(productTypeId, g.getId())
                .orElseGet(SsoGroupProductTypeBindingEntity::new);
        Instant now = Instant.now();
        if (b.getId() == null) {
            b.setId(UUID.randomUUID());
            b.setProductTypeId(productTypeId);
            b.setGroupCatalogId(g.getId());
            b.setCreatedAt(now);
            b.setCreatedBy(actor);
        }
        b.setRole(role);
        b.setUpdatedAt(now);
        bindingRepository.save(b);
        auditService.record("SSO_GROUP_BIND", actor, "SsoGroupBinding", b.getId().toString(),
                g.getGroupKey() + "=" + role + " pt=" + productTypeId);
        Map<String, Object> out = bindingView(b, g);
        out.put("cue", "SSO group bound to Product Type role (soft ACL)");
        return out;
    }

    @Transactional
    public Map<String, Object> unbind(UUID productTypeId, UUID bindingId, String actor) {
        SsoGroupProductTypeBindingEntity b = bindingRepository.findById(bindingId)
                .orElseThrow(() -> new IllegalArgumentException("Binding not found"));
        if (!productTypeId.equals(b.getProductTypeId())) {
            throw new IllegalArgumentException("Binding not in product type");
        }
        bindingRepository.delete(b);
        auditService.record("SSO_GROUP_UNBIND", actor, "SsoGroupBinding", bindingId.toString(), "unbound");
        return Map.of("deleted", true, "bindingId", bindingId.toString(),
                "cue", "SSO group binding removed");
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listBindings(UUID productTypeId) {
        requireType(productTypeId);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SsoGroupProductTypeBindingEntity b :
                bindingRepository.findByProductTypeIdOrderByCreatedAtDesc(productTypeId)) {
            SsoGroupCatalogEntity g = catalogRepository.findById(b.getGroupCatalogId()).orElse(null);
            items.add(bindingView(b, g));
        }
        return Map.of(
                "productTypeId", productTypeId.toString(),
                "count", items.size(),
                "items", items,
                "cue", "Product Type SSO group bindings");
    }

    @Transactional
    public Map<String, Object> apply(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        UUID onlyType = parseUuid(str(body, "productTypeId"));
        Instant now = Instant.now();
        int applied = 0;
        int removed = 0;
        List<Map<String, Object>> planned = new ArrayList<>();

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

        for (ProductTypeEntity t : types) {
            Set<String> keepSubjects = new java.util.HashSet<>();
            for (SsoGroupProductTypeBindingEntity b :
                    bindingRepository.findByProductTypeIdOrderByCreatedAtDesc(t.getId())) {
                SsoGroupCatalogEntity g = catalogRepository.findById(b.getGroupCatalogId()).orElse(null);
                if (g == null) continue;
                String subject = memberSubject(g.getGroupKey());
                keepSubjects.add(subject.toLowerCase(Locale.ROOT));
                Map<String, Object> plan = new LinkedHashMap<>();
                plan.put("productTypeId", t.getId().toString());
                plan.put("subject", subject);
                plan.put("role", b.getRole());
                plan.put("groupKey", g.getGroupKey());
                planned.add(plan);
                if (dryRun) continue;
                ProductTypeMemberEntity m = memberRepository
                        .findByProductTypeIdAndSubjectIgnoreCase(t.getId(), subject)
                        .orElseGet(ProductTypeMemberEntity::new);
                if (m.getId() == null) {
                    m.setId(UUID.randomUUID());
                    m.setProductTypeId(t.getId());
                    m.setSubject(subject);
                    m.setCreatedAt(now);
                    m.setCreatedBy(actor);
                }
                m.setRole(b.getRole());
                m.setSource(MEMBER_SOURCE);
                m.setUpdatedAt(now);
                memberRepository.save(m);
                applied++;
            }
            if (!dryRun) {
                for (ProductTypeMemberEntity stale :
                        memberRepository.findByProductTypeIdAndSource(t.getId(), MEMBER_SOURCE)) {
                    if (!keepSubjects.contains(stale.getSubject().toLowerCase(Locale.ROOT))) {
                        memberRepository.delete(stale);
                        removed++;
                    }
                }
            }
        }

        recordRun(tenantId, "apply", dryRun, 0, 0, dryRun ? planned.size() : applied,
                "removed=" + removed, actor);
        auditService.record("SSO_GROUP_APPLY", actor, "ProductTypeMember", "apply",
                "applied=" + (dryRun ? planned.size() : applied) + " removed=" + removed, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("membersApplied", dryRun ? planned.size() : applied);
        out.put("membersRemoved", dryRun ? 0 : removed);
        out.put("planned", planned.size() > 30 ? planned.subList(0, 30) : planned);
        out.put("cue", "Materialized SSO_GROUP members from bindings — advisory soft ACL only");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(String format, int limit) {
        int lim = Math.min(Math.max(limit, 1), 500);
        List<SsoGroupCatalogEntity> groups = catalogRepository.findAllByOrderByGroupKeyAsc();
        if (groups.size() > lim) groups = groups.subList(0, lim);
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", fmt);
        out.put("count", groups.size());
        if ("csv".equals(fmt)) {
            StringBuilder sb = new StringBuilder("id,groupKey,displayName,issuer,protocol,source,bindings\n");
            for (SsoGroupCatalogEntity g : groups) {
                long binds = bindingRepository.findByGroupCatalogId(g.getId()).size();
                sb.append(g.getId()).append(',')
                        .append(csv(g.getGroupKey())).append(',')
                        .append(csv(g.getDisplayName())).append(',')
                        .append(csv(g.getIssuer())).append(',')
                        .append(csv(g.getProtocol())).append(',')
                        .append(csv(g.getSource())).append(',')
                        .append(binds).append('\n');
            }
            out.put("csv", sb.toString());
        } else {
            List<Map<String, Object>> items = new ArrayList<>();
            for (SsoGroupCatalogEntity g : groups) {
                Map<String, Object> row = groupView(g);
                row.put("bindings", bindingRepository.findByGroupCatalogId(g.getId()).size());
                items.add(row);
            }
            out.put("items", items);
        }
        out.put("cue", "SSO group catalog export — not IdP directory dump");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> runs(int limit) {
        int lim = Math.min(Math.max(limit, 1), 50);
        List<SsoGroupSyncRunEntity> rows = runRepository.findTop50ByOrderByCreatedAtDesc();
        if (rows.size() > lim) rows = rows.subList(0, lim);
        List<Map<String, Object>> items = new ArrayList<>();
        for (SsoGroupSyncRunEntity r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("bound", r.getBound());
            m.put("membersApplied", r.getMembersApplied());
            m.put("detail", r.getDetail());
            m.put("actor", r.getActor());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            items.add(m);
        }
        return Map.of("count", items.size(), "items", items, "cue", "SSO group sync/apply runs");
    }

    /** Highest role from bindings matching any of the presented group keys. */
    @Transactional(readOnly = true)
    public String resolveGroupRole(UUID productTypeId, List<String> groups) {
        if (groups == null || groups.isEmpty()) return null;
        Set<String> keys = new java.util.HashSet<>();
        for (String g : groups) {
            if (g != null && !g.isBlank()) keys.add(g.trim().toLowerCase(Locale.ROOT));
        }
        if (keys.isEmpty()) return null;
        String best = null;
        int bestRank = 0;
        for (SsoGroupProductTypeBindingEntity b :
                bindingRepository.findByProductTypeIdOrderByCreatedAtDesc(productTypeId)) {
            SsoGroupCatalogEntity g = catalogRepository.findById(b.getGroupCatalogId()).orElse(null);
            if (g == null) continue;
            if (!keys.contains(g.getGroupKey().toLowerCase(Locale.ROOT))) continue;
            int rank = rank(b.getRole());
            if (rank > bestRank) {
                bestRank = rank;
                best = b.getRole();
            }
        }
        return best;
    }

    public static String memberSubject(String groupKey) {
        return "group:" + groupKey;
    }

    private int autoBindGroup(SsoGroupCatalogEntity g, String role, UUID tenantId, String actor, Instant now) {
        List<ProductTypeEntity> types = productTypeRepository.findAll();
        if (tenantId != null) {
            types = types.stream()
                    .filter(t -> tenantId.equals(t.getTenantId()) || t.getTenantId() == null)
                    .toList();
        }
        if (types.isEmpty()) return 0;
        // Bind seed groups to the first product type only (lab cue)
        ProductTypeEntity t = types.get(0);
        SsoGroupProductTypeBindingEntity b = bindingRepository
                .findByProductTypeIdAndGroupCatalogId(t.getId(), g.getId())
                .orElseGet(SsoGroupProductTypeBindingEntity::new);
        if (b.getId() == null) {
            b.setId(UUID.randomUUID());
            b.setProductTypeId(t.getId());
            b.setGroupCatalogId(g.getId());
            b.setCreatedAt(now);
            b.setCreatedBy(actor);
        }
        b.setRole(normalizeRole(role));
        b.setUpdatedAt(now);
        bindingRepository.save(b);
        return 1;
    }

    private SsoGroupCatalogEntity upsertGroup(UUID tenantId, String key, String display,
                                              String issuer, String protocol, String source, Instant now) {
        String iss = issuer == null ? DEFAULT_ISSUER : issuer;
        SsoGroupCatalogEntity g = catalogRepository
                .findByTenantIdAndGroupKeyAndIssuer(tenantId, key, iss)
                .or(() -> catalogRepository.findByGroupKeyIgnoreCase(key))
                .orElseGet(SsoGroupCatalogEntity::new);
        if (g.getId() == null) {
            g.setId(UUID.randomUUID());
            g.setCreatedAt(now);
            g.setTenantId(tenantId);
            g.setGroupKey(key);
        }
        g.setDisplayName(display);
        g.setIssuer(iss);
        g.setProtocol(protocol == null ? "OIDC" : protocol.toUpperCase(Locale.ROOT));
        g.setSource(source);
        g.setSyncedAt(now);
        g.setUpdatedAt(now);
        g.setRawJson("{\"groupKey\":\"" + key + "\",\"source\":\"" + source + "\"}");
        return catalogRepository.save(g);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted, int bound,
                           int applied, String detail, String actor) {
        SsoGroupSyncRunEntity r = new SsoGroupSyncRunEntity();
        r.setId(UUID.randomUUID());
        r.setTenantId(tenantId);
        r.setMode(mode);
        r.setDryRun(dryRun);
        r.setUpserted(upserted);
        r.setBound(bound);
        r.setMembersApplied(applied);
        r.setDetail(detail);
        r.setActor(actor);
        r.setCreatedAt(Instant.now());
        runRepository.save(r);
    }

    private List<SsoGroupCatalogEntity> catalogFor(UUID tenantId) {
        if (tenantId == null) return catalogRepository.findAllByOrderByGroupKeyAsc();
        List<SsoGroupCatalogEntity> scoped = catalogRepository.findByTenantIdOrderByGroupKeyAsc(tenantId);
        if (!scoped.isEmpty()) return scoped;
        return catalogRepository.findAllByOrderByGroupKeyAsc();
    }

    private ProductTypeEntity requireType(UUID id) {
        return productTypeRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
    }

    private Map<String, Object> groupView(SsoGroupCatalogEntity g) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", g.getId().toString());
        m.put("groupKey", g.getGroupKey());
        m.put("displayName", g.getDisplayName());
        m.put("issuer", g.getIssuer());
        m.put("protocol", g.getProtocol());
        m.put("source", g.getSource());
        m.put("memberSubject", memberSubject(g.getGroupKey()));
        m.put("syncedAt", g.getSyncedAt() == null ? null : g.getSyncedAt().toString());
        return m;
    }

    private Map<String, Object> bindingView(SsoGroupProductTypeBindingEntity b, SsoGroupCatalogEntity g) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", b.getId().toString());
        m.put("productTypeId", b.getProductTypeId().toString());
        m.put("groupCatalogId", b.getGroupCatalogId().toString());
        m.put("groupKey", g == null ? null : g.getGroupKey());
        m.put("displayName", g == null ? null : g.getDisplayName());
        m.put("role", b.getRole());
        m.put("createdAt", b.getCreatedAt() == null ? null : b.getCreatedAt().toString());
        return m;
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

    private static UUID parseUuid(String s) {
        if (s == null || s.isBlank()) return null;
        try {
            return UUID.fromString(s.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid UUID: " + s);
        }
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
