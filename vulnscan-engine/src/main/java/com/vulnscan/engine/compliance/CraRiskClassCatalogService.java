package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CraRiskClassEntity;
import com.vulnscan.core.entity.CraRiskClassSyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CraRiskClassRepository;
import com.vulnscan.core.repository.CraRiskClassSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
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
 * Wave 161 — CRA product risk-class / CE marking cue catalog lite.
 * Lab heuristics from ACTIVE CRA products (Wave 127) — not notified-body classification SaaS
 * / not full CRA risk-engine.
 */
@Service
public class CraRiskClassCatalogService {

    public static final String CUE =
            "CRA risk-class catalog lite — not notified-body classification SaaS / not full CRA risk-engine";

    private static final Set<String> RISK_CLASSES = Set.of("DEFAULT", "IMPORTANT", "CRITICAL");

    private final CraRiskClassRepository riskClassRepository;
    private final CraRiskClassSyncRunRepository syncRunRepository;
    private final CraProductRepository productRepository;
    private final AuditService auditService;
    private final ObjectProvider<CraNis2EvidenceService> evidenceServiceProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public CraRiskClassCatalogService(CraRiskClassRepository riskClassRepository,
                                        CraRiskClassSyncRunRepository syncRunRepository,
                                        CraProductRepository productRepository,
                                        AuditService auditService,
                                        @Autowired(required = false) ObjectProvider<CraNis2EvidenceService> evidenceServiceProvider) {
        this.riskClassRepository = riskClassRepository;
        this.syncRunRepository = syncRunRepository;
        this.productRepository = productRepository;
        this.auditService = auditService;
        this.evidenceServiceProvider = evidenceServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, String status, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String st = status == null || status.isBlank() ? null : status.trim().toUpperCase(Locale.ROOT);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraRiskClassEntity e : rowsFor(tenantId)) {
            if (st != null && !st.equals(e.getStatus())) continue;
            items.add(rowView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 161);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraRiskClassEntity> all = rowsFor(tenantId);
        int active = 0, draft = 0, critical = 0, important = 0, defaultClass = 0, ceMarked = 0;
        for (CraRiskClassEntity e : all) {
            if ("ACTIVE".equals(e.getStatus())) active++;
            else draft++;
            switch (nullToEmpty(e.getRiskClass()).toUpperCase(Locale.ROOT)) {
                case "CRITICAL" -> critical++;
                case "IMPORTANT" -> important++;
                default -> defaultClass++;
            }
            if (e.isCeMarking()) ceMarked++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("active", active);
        out.put("draft", draft);
        out.put("critical", critical);
        out.put("important", important);
        out.put("defaultClass", defaultClass);
        out.put("ceMarked", ceMarked);
        out.put("activeProducts", activeProducts(tenantId).size());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 161);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        Map<String, Object> sum = summary(tenantId);
        int products = intVal(sum.get("activeProducts"));
        int classified = intVal(sum.get("active"));
        double score = products == 0 ? 0.0 : round(100.0 * classified / products);
        List<String> gaps = new ArrayList<>();
        if (products == 0) {
            gaps.add("No ACTIVE CRA products — sync Wave 127 products first");
        } else if (classified < products) {
            gaps.add("Some ACTIVE products missing risk-class rows — run sync");
        }
        if (intVal(sum.get("critical")) == 0 && products > 0) {
            gaps.add("No CRITICAL risk-class cues seeded — review embedded/device products");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("scorePercent", score);
        out.put("activeProducts", products);
        out.put("classifiedActive", classified);
        out.put("critical", sum.get("critical"));
        out.put("important", sum.get("important"));
        out.put("ceMarked", sum.get("ceMarked"));
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("wave", 161);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> lookupCue(UUID tenantId, String productRemoteId) {
        if (productRemoteId == null || productRemoteId.isBlank()) return Map.of();
        return riskClassRepository.findByTenantIdAndProductRemoteId(tenantId, productRemoteId.trim())
                .map(this::publicCueView)
                .orElseGet(() -> {
                    CraProductEntity p = productRepository.findByTenantIdAndRemoteId(tenantId, productRemoteId.trim())
                            .or(() -> productRepository.findByRemoteId(productRemoteId.trim()))
                            .orElse(null);
                    if (p == null || !"ACTIVE".equalsIgnoreCase(p.getStatus())) return Map.of();
                    Map<String, Object> h = heuristicFor(p);
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("riskClass", h.get("riskClass"));
                    m.put("ceMarking", h.get("ceMarking"));
                    return m;
                });
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int productsEnsured = 0;
        if (forceSeed && !dryRun) {
            CraNis2EvidenceService evidence = evidenceServiceProvider.getIfAvailable();
            if (evidence != null) {
                Map<String, Object> r = evidence.syncProducts(
                        Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                productsEnsured = intVal(r.get("upserted"));
            }
        }

        List<CraProductEntity> products = activeProducts(tenantId);
        int upserted = 0, classified = 0;
        List<Map<String, Object>> preview = new ArrayList<>();

        if (!dryRun) {
            Instant now = Instant.now();
            for (CraProductEntity p : products) {
                CraRiskClassEntity saved = upsertFromProduct(tenantId, p, forceSeed ? "SEED" : "SYNC", now);
                upserted++;
                if ("ACTIVE".equals(saved.getStatus())) classified++;
            }
            recordRun(tenantId, forceSeed ? "risk-class-forceSeed" : "risk-class-sync", false,
                    upserted, classified,
                    "products=" + productsEnsured + " upserted=" + upserted, actor);
            auditService.record("CRA_RISK_CLASS_SYNC", actor, "CraRiskClass", null,
                    "upserted=" + upserted + " forceSeed=" + forceSeed, tenantId);
        } else {
            for (CraProductEntity p : products) {
                preview.add(heuristicPreview(p));
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("classified", dryRun ? 0 : classified);
        out.put("productsEnsured", productsEnsured);
        out.put("preview", dryRun ? preview : List.of());
        out.put("wave", 161);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to persist risk-class cues" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> classify(UUID id, Map<String, Object> body, UUID tenantId, String actor) {
        CraRiskClassEntity entity = riskClassRepository.findById(id)
                .filter(e -> tenantId == null || tenantId.equals(e.getTenantId()))
                .orElseThrow(() -> new IllegalArgumentException("risk class row not found"));

        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String riskClass = body != null && body.get("riskClass") != null
                ? normalizeRiskClass(String.valueOf(body.get("riskClass")))
                : entity.getRiskClass();
        boolean ceMarking = body != null && body.get("ceMarking") != null
                ? Boolean.parseBoolean(String.valueOf(body.get("ceMarking")))
                : entity.isCeMarking();

        Map<String, Object> preview = rowView(entity);
        preview.put("wouldRiskClass", riskClass);
        preview.put("wouldCeMarking", ceMarking);
        preview.put("wouldStatus", "ACTIVE");

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("row", preview);
            out.put("cue", "Would classify product risk-class cue (dry-run)");
            return out;
        }

        entity.setRiskClass(riskClass);
        entity.setCeMarking(ceMarking);
        entity.setStatus("ACTIVE");
        entity.setSource("MANUAL");
        entity.setUpdatedAt(Instant.now());
        riskClassRepository.save(entity);

        auditService.record("CRA_RISK_CLASS_CLASSIFY", actor, "CraRiskClass", entity.getId().toString(),
                "riskClass=" + riskClass + " ceMarking=" + ceMarking, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("row", rowView(entity));
        out.put("wave", 161);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> pullMapped(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        Map<String, Object> syncResult = dryRun
                ? Map.of("skipped", true)
                : sync(Map.of("forceSeed", forceSeed, "dryRun", false), tenantId, actor);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sync", syncResult);
        out.put("cue", CUE);
        return out;
    }

    private CraRiskClassEntity upsertFromProduct(UUID tenantId, CraProductEntity p, String source, Instant now) {
        Map<String, Object> h = heuristicFor(p);
        CraRiskClassEntity e = riskClassRepository
                .findByTenantIdAndProductRemoteId(tenantId, p.getRemoteId())
                .orElseGet(CraRiskClassEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(now);
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(p.getRemoteId());
        e.setRiskClass(String.valueOf(h.get("riskClass")));
        e.setCeMarking(Boolean.TRUE.equals(h.get("ceMarking")));
        e.setIntendedUseCue(String.valueOf(h.get("intendedUseCue")));
        try {
            e.setStandardsJson(mapper.writeValueAsString(h.get("standards")));
        } catch (Exception ex) {
            e.setStandardsJson("[]");
        }
        e.setStatus("ACTIVE");
        e.setDetailJson(String.valueOf(h.get("detail")));
        e.setSource(source);
        e.setUpdatedAt(now);
        return riskClassRepository.save(e);
    }

    private Map<String, Object> heuristicFor(CraProductEntity p) {
        String type = nullToEmpty(p.getProductType()).toUpperCase(Locale.ROOT);
        boolean ce = p.isCeMarking();
        String riskClass = "DEFAULT";
        if (ce && ("EMBEDDED".equals(type) || "DEVICE".equals(type) || "FIRMWARE".equals(type))) {
            riskClass = "CRITICAL";
        } else if (ce && "SOFTWARE".equals(type)) {
            riskClass = "IMPORTANT";
        } else if (ce) {
            riskClass = "IMPORTANT";
        }
        List<String> standards = new ArrayList<>();
        if (ce) standards.add("EN 18031 (lab cue)");
        if ("CRITICAL".equals(riskClass)) standards.add("CRA Annex I essential requirements (lab cue)");
        String intended = p.getDescription() == null || p.getDescription().isBlank()
                ? "General-purpose product with CRA conformity obligations (lab cue)"
                : p.getDescription().trim();
        if (intended.length() > 480) intended = intended.substring(0, 480) + "…";

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("riskClass", riskClass);
        out.put("ceMarking", ce);
        out.put("intendedUseCue", intended);
        out.put("standards", standards);
        out.put("detail", "heuristic productType=" + type + " ceMarking=" + ce);
        return out;
    }

    private Map<String, Object> heuristicPreview(CraProductEntity p) {
        Map<String, Object> h = heuristicFor(p);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("productRemoteId", p.getRemoteId());
        m.put("productName", p.getName());
        m.put("riskClass", h.get("riskClass"));
        m.put("ceMarking", h.get("ceMarking"));
        return m;
    }

    private static String normalizeRiskClass(String raw) {
        String v = raw == null ? "" : raw.trim().toUpperCase(Locale.ROOT);
        if (!RISK_CLASSES.contains(v)) {
            throw new IllegalArgumentException("riskClass must be DEFAULT, IMPORTANT, or CRITICAL");
        }
        return v;
    }

    private List<CraProductEntity> activeProducts(UUID tenantId) {
        List<CraProductEntity> all = tenantId == null
                ? productRepository.findAllByOrderByNameAsc()
                : productRepository.findByTenantIdOrderByNameAsc(tenantId);
        if (all.isEmpty() && tenantId != null) {
            all = productRepository.findAllByOrderByNameAsc();
        }
        return all.stream().filter(p -> "ACTIVE".equalsIgnoreCase(p.getStatus())).toList();
    }

    private List<CraRiskClassEntity> rowsFor(UUID tenantId) {
        return tenantId == null
                ? riskClassRepository.findAllByOrderByProductRemoteIdAsc()
                : riskClassRepository.findByTenantIdOrderByProductRemoteIdAsc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int upserted, int classified,
                           String detail, String actor) {
        CraRiskClassSyncRunEntity run = new CraRiskClassSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setUpserted(upserted);
        run.setClassified(classified);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraRiskClassSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraRiskClassSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("upserted", r.getUpserted());
            m.put("classified", r.getClassified());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> rowView(CraRiskClassEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("productRemoteId", e.getProductRemoteId());
        m.put("riskClass", e.getRiskClass());
        m.put("ceMarking", e.isCeMarking());
        m.put("intendedUseCue", e.getIntendedUseCue());
        m.put("standardsJson", e.getStandardsJson());
        m.put("status", e.getStatus());
        m.put("source", e.getSource());
        m.put("updatedAt", e.getUpdatedAt() == null ? null : e.getUpdatedAt().toString());
        return m;
    }

    private Map<String, Object> publicCueView(CraRiskClassEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("riskClass", e.getRiskClass());
        m.put("ceMarking", e.isCeMarking());
        return m;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }

    private static double round(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    private static int intVal(Object v) {
        if (v instanceof Number n) return n.intValue();
        if (v == null) return 0;
        try {
            return Integer.parseInt(String.valueOf(v));
        } catch (NumberFormatException e) {
            return 0;
        }
    }
}
