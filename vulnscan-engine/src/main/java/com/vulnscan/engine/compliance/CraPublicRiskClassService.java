package com.vulnscan.engine.compliance;

import com.vulnscan.core.entity.CraPublicRiskClassEntity;
import com.vulnscan.core.entity.CraPublicRiskClassSyncRunEntity;
import com.vulnscan.core.entity.CraRiskClassEntity;
import com.vulnscan.core.repository.CraPublicRiskClassRepository;
import com.vulnscan.core.repository.CraPublicRiskClassSyncRunRepository;
import com.vulnscan.core.repository.CraRiskClassRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 166 — CRA public risk-class transparency lite.
 * Publishes Wave 161 ACTIVE risk-class cues anonymously — not notified-body portal
 * / not classification SaaS.
 */
@Service
public class CraPublicRiskClassService {

    public static final String CUE =
            "CRA public risk-class transparency lite — not notified-body portal / not classification SaaS";

    private static final List<String> SEED_PRODUCTS = List.of("vulnscan-server", "edge-gateway-fw");

    private final CraPublicRiskClassRepository publicRepository;
    private final CraPublicRiskClassSyncRunRepository syncRunRepository;
    private final CraRiskClassRepository riskClassRepository;
    private final AuditService auditService;
    private final ObjectProvider<CraRiskClassCatalogService> riskClassServiceProvider;

    public CraPublicRiskClassService(CraPublicRiskClassRepository publicRepository,
                                       CraPublicRiskClassSyncRunRepository syncRunRepository,
                                       CraRiskClassRepository riskClassRepository,
                                       AuditService auditService,
                                       ObjectProvider<CraRiskClassCatalogService> riskClassServiceProvider) {
        this.publicRepository = publicRepository;
        this.syncRunRepository = syncRunRepository;
        this.riskClassRepository = riskClassRepository;
        this.auditService = auditService;
        this.riskClassServiceProvider = riskClassServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublished(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (CraPublicRiskClassEntity e : publishedFor(tenantId)) {
            items.add(publicView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 166);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPublished(String productRemoteId, UUID tenantId) {
        String rid = productRemoteId == null ? "" : productRemoteId.trim();
        CraPublicRiskClassEntity e = resolvePublished(rid, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Published risk-class not found"));
        Map<String, Object> out = new LinkedHashMap<>(publicView(e));
        out.put("wave", 166);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CraPublicRiskClassEntity> all = rowsFor(tenantId);
        int published = 0, draft = 0, critical = 0, important = 0, ceMarked = 0;
        for (CraPublicRiskClassEntity e : all) {
            if (e.isPublished()) {
                published++;
                switch (nullToEmpty(e.getRiskClass()).toUpperCase()) {
                    case "CRITICAL" -> critical++;
                    case "IMPORTANT" -> important++;
                    default -> { }
                }
                if (e.isCeMarking()) ceMarked++;
            } else {
                draft++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("published", published);
        out.put("draft", draft);
        out.put("critical", critical);
        out.put("important", important);
        out.put("ceMarked", ceMarked);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 166);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int riskClassesEnsured = 0;
        if (forceSeed && !dryRun) {
            CraRiskClassCatalogService riskSvc = riskClassServiceProvider.getIfAvailable();
            if (riskSvc != null) {
                Map<String, Object> r = riskSvc.sync(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                riskClassesEnsured = intVal(r.get("upserted"));
            }
        }

        List<CraRiskClassEntity> active = activeRiskClasses(tenantId);
        int upserted = 0;
        if (!dryRun) {
            Instant now = Instant.now();
            for (CraRiskClassEntity rc : active) {
                upsertFromRiskClass(tenantId, rc, forceSeed ? "SEED" : "SYNC", now);
                upserted++;
            }
            recordRun(tenantId, forceSeed ? "public-risk-forceSeed" : "public-risk-sync", false,
                    0, upserted,
                    "riskClasses=" + riskClassesEnsured + " upserted=" + upserted, actor);
            auditService.record("CRA_PUBLIC_RISK_CLASS_SYNC", actor, "CraPublicRiskClass", null,
                    "upserted=" + upserted + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("published", 0);
        out.put("riskClassesEnsured", riskClassesEnsured);
        out.put("seedProducts", SEED_PRODUCTS);
        out.put("wave", 166);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to upsert risk-class cues" : CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> publish(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String productRemoteId = body == null || body.get("productRemoteId") == null
                ? null : String.valueOf(body.get("productRemoteId")).trim();

        int published = 0;
        List<String> publishedIds = new ArrayList<>();
        if (!dryRun) {
            if (productRemoteId != null && !productRemoteId.isBlank()) {
                if (publishOne(productRemoteId, tenantId)) {
                    published = 1;
                    publishedIds.add(productRemoteId);
                }
            } else {
                for (CraPublicRiskClassEntity e : rowsFor(tenantId)) {
                    if (!e.isPublished()) {
                        if (publishEntity(e)) {
                            published++;
                            publishedIds.add(e.getProductRemoteId());
                        }
                    }
                }
            }
            recordRun(tenantId, "PUBLISH", false, published, published,
                    "products=" + publishedIds, actor);
            auditService.record("CRA_PUBLIC_RISK_CLASS_PUBLISH", actor, "CraPublicRiskClass",
                    productRemoteId == null ? "all" : productRemoteId,
                    "published=" + published + " dryRun=false", tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("published", dryRun ? 0 : published);
        out.put("productRemoteIds", dryRun ? List.of() : publishedIds);
        out.put("wave", 166);
        out.put("cue", dryRun ? "Would publish CRA public risk-class cues" : CUE);
        return out;
    }

    private void upsertFromRiskClass(UUID tenantId, CraRiskClassEntity rc, String source, Instant now) {
        CraPublicRiskClassEntity e = publicRepository
                .findByTenantIdAndProductRemoteId(tenantId, rc.getProductRemoteId())
                .orElseGet(CraPublicRiskClassEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(now);
            e.setPublished(false);
        }
        e.setTenantId(tenantId);
        e.setProductRemoteId(rc.getProductRemoteId());
        e.setRiskClass(rc.getRiskClass());
        e.setCeMarking(rc.isCeMarking());
        e.setIntendedUseCue(rc.getIntendedUseCue());
        e.setSource(source);
        e.setUpdatedAt(now);
        publicRepository.save(e);
    }

    private boolean publishOne(String productRemoteId, UUID tenantId) {
        CraPublicRiskClassEntity e = publicRepository.findByTenantIdAndProductRemoteId(tenantId, productRemoteId)
                .or(() -> publicRepository.findByProductRemoteId(productRemoteId))
                .orElseThrow(() -> new IllegalArgumentException("Risk-class row not found — sync first"));
        return publishEntity(e);
    }

    private boolean publishEntity(CraPublicRiskClassEntity e) {
        if (e.isPublished()) return false;
        Instant now = Instant.now();
        e.setPublished(true);
        e.setPublishedAt(now);
        if (e.getPublicToken() == null || e.getPublicToken().isBlank()) {
            e.setPublicToken(shortToken());
        }
        e.setUpdatedAt(now);
        publicRepository.save(e);
        return true;
    }

    private List<CraRiskClassEntity> activeRiskClasses(UUID tenantId) {
        List<CraRiskClassEntity> all = tenantId == null
                ? riskClassRepository.findAllByOrderByProductRemoteIdAsc()
                : riskClassRepository.findByTenantIdOrderByProductRemoteIdAsc(tenantId);
        if (all.isEmpty() && tenantId != null) {
            all = riskClassRepository.findAllByOrderByProductRemoteIdAsc();
        }
        return all.stream().filter(r -> "ACTIVE".equalsIgnoreCase(r.getStatus())).toList();
    }

    private List<CraPublicRiskClassEntity> publishedFor(UUID tenantId) {
        return tenantId == null
                ? publicRepository.findByPublishedTrueOrderByProductRemoteIdAsc()
                : publicRepository.findByTenantIdAndPublishedTrueOrderByProductRemoteIdAsc(tenantId);
    }

    private java.util.Optional<CraPublicRiskClassEntity> resolvePublished(String rid, UUID tenantId) {
        if (tenantId != null) {
            return publicRepository.findByTenantIdAndProductRemoteId(tenantId, rid)
                    .filter(CraPublicRiskClassEntity::isPublished)
                    .or(() -> publicRepository.findByProductRemoteId(rid).filter(CraPublicRiskClassEntity::isPublished));
        }
        return publicRepository.findByProductRemoteId(rid).filter(CraPublicRiskClassEntity::isPublished);
    }

    private List<CraPublicRiskClassEntity> rowsFor(UUID tenantId) {
        return tenantId == null
                ? publicRepository.findAllByOrderByProductRemoteIdAsc()
                : publicRepository.findByTenantIdOrderByProductRemoteIdAsc(tenantId);
    }

    private static Map<String, Object> publicView(CraPublicRiskClassEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("productRemoteId", e.getProductRemoteId());
        m.put("riskClass", e.getRiskClass());
        m.put("ceMarking", e.isCeMarking());
        if (e.getIntendedUseCue() != null && !e.getIntendedUseCue().isBlank()) {
            m.put("intendedUseCue", e.getIntendedUseCue());
        }
        m.put("publicToken", e.getPublicToken());
        m.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        return m;
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int published, int upserted,
                           String detail, String actor) {
        CraPublicRiskClassSyncRunEntity run = new CraPublicRiskClassSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setPublished(published);
        run.setUpserted(upserted);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<CraPublicRiskClassSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CraPublicRiskClassSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("published", r.getPublished());
            m.put("upserted", r.getUpserted());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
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

    private static String shortToken() {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 16);
    }
}
