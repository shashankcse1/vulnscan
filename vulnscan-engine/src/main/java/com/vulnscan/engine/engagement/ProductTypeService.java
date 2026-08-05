package com.vulnscan.engine.engagement;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.ProductTypeEntity;
import com.vulnscan.core.entity.RemediationCampaignEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.ProductTypeRepository;
import com.vulnscan.core.repository.RemediationCampaignRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 84 — DefectDojo Product Type → Product (Application) → Engagement hierarchy lite.
 */
@Service
public class ProductTypeService {

    private final ProductTypeRepository productTypeRepository;
    private final ApplicationRepository applicationRepository;
    private final RemediationCampaignRepository campaignRepository;
    private final AuditService auditService;

    public ProductTypeService(ProductTypeRepository productTypeRepository,
                              ApplicationRepository applicationRepository,
                              RemediationCampaignRepository campaignRepository,
                              AuditService auditService) {
        this.productTypeRepository = productTypeRepository;
        this.applicationRepository = applicationRepository;
        this.campaignRepository = campaignRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String q, Boolean active, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (ProductTypeEntity e : typesFor(tenantId)) {
            if (active != null && e.isActive() != active) continue;
            if (needle != null) {
                String hay = (e.getName() + " " + nullToEmpty(e.getDescription())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(typeView(e, true));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "DefectDojo Product Types — Product→Engagement hierarchy (Wave 84)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<ProductTypeEntity> types = typesFor(tenantId);
        int active = 0;
        int products = 0;
        int engagements = 0;
        int unboundApps = 0;
        for (ProductTypeEntity t : types) {
            if (t.isActive()) active++;
            products += (int) applicationRepository.countByProductTypeId(t.getId());
        }
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (tenantId != null && a.getTenantId() != null && !tenantId.equals(a.getTenantId())) continue;
            if (a.getProductTypeId() == null) {
                unboundApps++;
            } else {
                engagements += campaignRepository.findByApplicationIdOrderByCreatedAtDesc(a.getId()).size();
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("productTypes", types.size());
        out.put("active", active);
        out.put("productsBound", products);
        out.put("productsUnbound", unboundApps);
        out.put("engagementsUnderTypes", engagements);
        out.put("seedSource", productTypeRepository.countBySource("SEED"));
        out.put("cue", "Product Type hierarchy summary (Wave 84)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> get(UUID id) {
        ProductTypeEntity e = productTypeRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
        Map<String, Object> out = typeView(e, true);
        out.put("products", listProducts(id).get("items"));
        out.put("cue", "Product Type detail with bound products");
        return out;
    }

    @Transactional
    public Map<String, Object> create(Map<String, Object> body, UUID tenantId, String actor) {
        if (body == null || body.get("name") == null || String.valueOf(body.get("name")).isBlank()) {
            throw new IllegalArgumentException("name required");
        }
        String name = String.valueOf(body.get("name")).trim();
        productTypeRepository.findByTenantIdAndName(tenantId, name).ifPresent(x -> {
            throw new IllegalArgumentException("Product type already exists: " + name);
        });
        if (tenantId == null) {
            productTypeRepository.findByName(name).ifPresent(x -> {
                throw new IllegalArgumentException("Product type already exists: " + name);
            });
        }
        ProductTypeEntity e = new ProductTypeEntity();
        e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setName(name);
        e.setDescription(body.get("description") == null ? null : String.valueOf(body.get("description")));
        e.setCriticality(parseCriticality(body.get("criticality")));
        e.setActive(body.get("active") == null || Boolean.parseBoolean(String.valueOf(body.get("active"))));
        e.setSource(body.get("source") == null ? "MANUAL" : String.valueOf(body.get("source")));
        e.setCreatedAt(Instant.now());
        e.setUpdatedAt(Instant.now());
        productTypeRepository.save(e);
        auditService.record("PRODUCT_TYPE_CREATED", actor, "ProductType", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = typeView(e, false);
        out.put("cue", "Product type created");
        return out;
    }

    @Transactional
    public Map<String, Object> update(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        ProductTypeEntity e = productTypeRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
        if (body != null) {
            if (body.get("name") != null && !String.valueOf(body.get("name")).isBlank()) {
                e.setName(String.valueOf(body.get("name")).trim());
            }
            if (body.containsKey("description")) {
                e.setDescription(body.get("description") == null ? null : String.valueOf(body.get("description")));
            }
            if (body.get("criticality") != null) {
                e.setCriticality(parseCriticality(body.get("criticality")));
            }
            if (body.get("active") != null) {
                e.setActive(Boolean.parseBoolean(String.valueOf(body.get("active"))));
            }
        }
        e.setUpdatedAt(Instant.now());
        productTypeRepository.save(e);
        auditService.record("PRODUCT_TYPE_UPDATED", actor, "ProductType", e.getId().toString(),
                e.getName(), tenantId);
        Map<String, Object> out = typeView(e, true);
        out.put("cue", "Product type updated");
        return out;
    }

    @Transactional
    public Map<String, Object> seed(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean bindExisting = body == null || body.get("bindExisting") == null
                || Boolean.parseBoolean(String.valueOf(body.get("bindExisting")));

        Object[][] seeds = {
                {"Research and Development", "Internal R&D and prototypes", 3},
                {"Business Critical", "Revenue-critical customer-facing systems", 1},
                {"Third Party", "Vendor / SaaS integrations", 3},
                {"Infrastructure", "Platform, identity, and shared services", 2},
        };
        List<Map<String, Object>> items = new ArrayList<>();
        int created = 0;
        for (Object[] s : seeds) {
            String name = String.valueOf(s[0]);
            ProductTypeEntity existing = (tenantId == null
                    ? productTypeRepository.findByName(name)
                    : productTypeRepository.findByTenantIdAndName(tenantId, name))
                    .orElse(null);
            if (existing != null) {
                items.add(typeView(existing, true));
                continue;
            }
            if (dryRun) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("name", name);
                row.put("wouldCreate", true);
                items.add(row);
                continue;
            }
            Map<String, Object> createBody = new LinkedHashMap<>();
            createBody.put("name", name);
            createBody.put("description", s[1]);
            createBody.put("criticality", s[2]);
            createBody.put("source", "SEED");
            items.add(create(createBody, tenantId, actor));
            created++;
        }

        int bound = 0;
        if (!dryRun && bindExisting) {
            List<ProductTypeEntity> types = typesFor(tenantId);
            List<ApplicationEntity> apps = applicationRepository.findAll();
            int i = 0;
            for (ApplicationEntity a : apps) {
                if (a.getProductTypeId() != null) continue;
                if (types.isEmpty()) break;
                ProductTypeEntity t = types.get(i % types.size());
                a.setProductTypeId(t.getId());
                applicationRepository.save(a);
                bound++;
                i++;
            }
        }

        auditService.record("PRODUCT_TYPE_SEED", actor, "ProductType", null,
                "created=" + created + " bound=" + bound + " dryRun=" + dryRun, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("created", dryRun ? 0 : created);
        out.put("boundProducts", dryRun ? 0 : bound);
        out.put("items", items);
        out.put("cue", dryRun
                ? "Product type seed dry-run — set dryRun:false; bindExisting distributes unbound apps"
                : "Product types seeded");
        return out;
    }

    @Transactional
    public Map<String, Object> bindProducts(UUID productTypeId, Map<String, Object> body,
                                            UUID tenantId, String actor) {
        ProductTypeEntity type = productTypeRepository.findById(productTypeId)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
        if (body == null || !(body.get("applicationIds") instanceof List<?> ids) || ids.isEmpty()) {
            throw new IllegalArgumentException("applicationIds required");
        }
        List<Map<String, Object>> bound = new ArrayList<>();
        for (Object o : ids) {
            UUID appId = UUID.fromString(String.valueOf(o));
            ApplicationEntity app = applicationRepository.findById(appId)
                    .orElseThrow(() -> new IllegalArgumentException("Application not found: " + appId));
            app.setProductTypeId(type.getId());
            applicationRepository.save(app);
            bound.add(productView(app));
        }
        auditService.record("PRODUCT_TYPE_BIND", actor, "ProductType", type.getId().toString(),
                "bound=" + bound.size(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("productTypeId", type.getId().toString());
        out.put("name", type.getName());
        out.put("bound", bound.size());
        out.put("products", bound);
        out.put("cue", "Products bound to Product Type");
        return out;
    }

    @Transactional
    public Map<String, Object> unbindProduct(UUID productTypeId, Map<String, Object> body,
                                             UUID tenantId, String actor) {
        productTypeRepository.findById(productTypeId)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
        if (body == null || body.get("applicationId") == null) {
            throw new IllegalArgumentException("applicationId required");
        }
        UUID appId = UUID.fromString(String.valueOf(body.get("applicationId")));
        ApplicationEntity app = applicationRepository.findById(appId)
                .orElseThrow(() -> new IllegalArgumentException("Application not found"));
        if (app.getProductTypeId() != null && !productTypeId.equals(app.getProductTypeId())) {
            throw new IllegalArgumentException("Application not bound to this product type");
        }
        app.setProductTypeId(null);
        applicationRepository.save(app);
        auditService.record("PRODUCT_TYPE_UNBIND", actor, "ProductType", productTypeId.toString(),
                appId.toString(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("unbound", true);
        out.put("applicationId", appId.toString());
        out.put("cue", "Product unbound from Product Type");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listProducts(UUID productTypeId) {
        productTypeRepository.findById(productTypeId)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
        List<Map<String, Object>> items = new ArrayList<>();
        for (ApplicationEntity a : applicationRepository.findByProductTypeIdOrderByNameAsc(productTypeId)) {
            items.add(productView(a));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "Products (Applications) under Product Type");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> tree(UUID productTypeId) {
        ProductTypeEntity type = productTypeRepository.findById(productTypeId)
                .orElseThrow(() -> new IllegalArgumentException("Product type not found"));
        List<Map<String, Object>> products = new ArrayList<>();
        int engagementCount = 0;
        for (ApplicationEntity a : applicationRepository.findByProductTypeIdOrderByNameAsc(productTypeId)) {
            Map<String, Object> p = productView(a);
            List<Map<String, Object>> engagements = new ArrayList<>();
            for (RemediationCampaignEntity c : campaignRepository.findByApplicationIdOrderByCreatedAtDesc(a.getId())) {
                Map<String, Object> eng = new LinkedHashMap<>();
                eng.put("id", c.getId().toString());
                eng.put("title", c.getTitle());
                eng.put("status", c.getStatus());
                eng.put("findingCount", c.getFindingCount());
                eng.put("key", c.getCampaignKey());
                engagements.add(eng);
            }
            p.put("engagements", engagements);
            p.put("engagementCount", engagements.size());
            engagementCount += engagements.size();
            products.add(p);
        }
        Map<String, Object> out = typeView(type, false);
        out.put("products", products);
        out.put("productCount", products.size());
        out.put("engagementCount", engagementCount);
        out.put("cue", "Product Type → Product → Engagement tree (Wave 84)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> hierarchy(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> items = new ArrayList<>();
        for (ProductTypeEntity t : typesFor(tenantId)) {
            if (!t.isActive()) continue;
            items.add(tree(t.getId()));
            if (items.size() >= lim) break;
        }
        // unbound products bucket
        List<Map<String, Object>> unbound = new ArrayList<>();
        for (ApplicationEntity a : applicationRepository.findAll()) {
            if (a.getProductTypeId() != null) continue;
            if (tenantId != null && a.getTenantId() != null && !tenantId.equals(a.getTenantId())) continue;
            unbound.add(productView(a));
            if (unbound.size() >= 50) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("unboundProducts", unbound);
        out.put("unboundCount", unbound.size());
        out.put("cue", "Full Product Type hierarchy (Wave 84)");
        return out;
    }

    private Map<String, Object> typeView(ProductTypeEntity e, boolean withCounts) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("name", e.getName());
        m.put("description", e.getDescription());
        m.put("criticality", e.getCriticality());
        m.put("active", e.isActive());
        m.put("source", e.getSource());
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        if (withCounts && e.getId() != null) {
            m.put("productCount", applicationRepository.countByProductTypeId(e.getId()));
        }
        return m;
    }

    private Map<String, Object> productView(ApplicationEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("name", a.getName());
        m.put("version", a.getVersion());
        m.put("criticality", a.getCriticality());
        m.put("productTypeId", a.getProductTypeId() == null ? null : a.getProductTypeId().toString());
        m.put("tags", a.getTags());
        m.put("engagementCount",
                campaignRepository.findByApplicationIdOrderByCreatedAtDesc(a.getId()).size());
        return m;
    }

    private List<ProductTypeEntity> typesFor(UUID tenantId) {
        if (tenantId == null) return productTypeRepository.findAllByOrderByNameAsc();
        List<ProductTypeEntity> t = productTypeRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (!t.isEmpty()) return t;
        return productTypeRepository.findAllByOrderByNameAsc();
    }

    private static int parseCriticality(Object o) {
        if (o == null) return 3;
        try {
            int v = Integer.parseInt(String.valueOf(o));
            return Math.max(1, Math.min(v, 5));
        } catch (Exception e) {
            return 3;
        }
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
