package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.CraProductEntity;
import com.vulnscan.core.entity.CsafAdvisoryEntity;
import com.vulnscan.core.entity.CsafPublicAdvisoryEntity;
import com.vulnscan.core.entity.CsafPublicAdvisorySyncRunEntity;
import com.vulnscan.core.repository.CraProductRepository;
import com.vulnscan.core.repository.CsafAdvisoryRepository;
import com.vulnscan.core.repository.CsafPublicAdvisoryRepository;
import com.vulnscan.core.repository.CsafPublicAdvisorySyncRunRepository;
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
 * Wave 169 — CSAF public advisory index deepen lite.
 * Anonymous list of published CSAF advisories — not ENISA EVD / not full CSAF provider network.
 */
@Service
public class CsafPublicAdvisoryIndexService {

    public static final String CUE =
            "CSAF public advisory index deepen lite — not ENISA EVD / not full CSAF provider network";

    private static final int DOC_MAX = 8192;

    private final CsafPublicAdvisoryRepository publicRepository;
    private final CsafPublicAdvisorySyncRunRepository syncRunRepository;
    private final CsafAdvisoryRepository advisoryRepository;
    private final CraProductRepository productRepository;
    private final AuditService auditService;
    private final ObjectProvider<CsafAdvisoryExportService> csafExportProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public CsafPublicAdvisoryIndexService(CsafPublicAdvisoryRepository publicRepository,
                                            CsafPublicAdvisorySyncRunRepository syncRunRepository,
                                            CsafAdvisoryRepository advisoryRepository,
                                            CraProductRepository productRepository,
                                            AuditService auditService,
                                            ObjectProvider<CsafAdvisoryExportService> csafExportProvider) {
        this.publicRepository = publicRepository;
        this.syncRunRepository = syncRunRepository;
        this.advisoryRepository = advisoryRepository;
        this.productRepository = productRepository;
        this.auditService = auditService;
        this.csafExportProvider = csafExportProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listPublished(UUID tenantId) {
        List<Map<String, Object>> items = new ArrayList<>();
        for (CsafPublicAdvisoryEntity e : publishedFor(tenantId)) {
            items.add(listView(e));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 169);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getPublishedDocument(String remoteId, UUID tenantId) {
        String rid = remoteId == null ? "" : remoteId.trim();
        CsafPublicAdvisoryEntity e = resolvePublished(rid, tenantId)
                .orElseThrow(() -> new IllegalArgumentException("Published CSAF advisory not found"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("remoteId", e.getRemoteId());
        out.put("advisoryId", e.getAdvisoryId());
        out.put("productRemoteId", e.getProductRemoteId());
        out.put("title", e.getTitle());
        out.put("severityCue", e.getSeverityCue());
        out.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        out.put("document", parseDocument(e.getDocumentJson()));
        out.put("wave", 169);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<CsafPublicAdvisoryEntity> all = rowsFor(tenantId);
        int published = 0, draft = 0;
        for (CsafPublicAdvisoryEntity e : all) {
            if (e.isPublished()) published++;
            else draft++;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("published", published);
        out.put("draft", draft);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 169);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int advisoriesEnsured = 0;
        if (forceSeed && !dryRun) {
            CsafAdvisoryExportService csaf = csafExportProvider.getIfAvailable();
            if (csaf != null) {
                Map<String, Object> r = csaf.pullMapped(
                        Map.of("forceSeed", true, "dryRun", false, "publishDryRun", false),
                        tenantId, actor);
                advisoriesEnsured = intVal(r.get("published"));
                if (advisoriesEnsured == 0) {
                    Object sync = r.get("sync");
                    if (sync instanceof Map<?, ?> sm) {
                        advisoriesEnsured = intVal(sm.get("upserted"));
                    }
                }
                publishAllDrafts(tenantId, actor);
            }
        }

        List<CsafAdvisoryEntity> published = publishedAdvisories(tenantId);
        int upserted = 0, pubCount = 0;
        if (!dryRun) {
            Instant now = Instant.now();
            for (CsafAdvisoryEntity adv : published) {
                persistPublished(tenantId, adv, forceSeed ? "SEED" : "SYNC", now);
                upserted++;
                pubCount++;
            }
            recordRun(tenantId, forceSeed ? "public-index-forceSeed" : "public-index-sync", false,
                    pubCount, upserted,
                    "advisories=" + advisoriesEnsured + " published=" + pubCount, actor);
            auditService.record("CSAF_PUBLIC_INDEX_SYNC", actor, "CsafPublicAdvisory", null,
                    "published=" + pubCount + " forceSeed=" + forceSeed, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("upserted", dryRun ? 0 : upserted);
        out.put("published", dryRun ? 0 : pubCount);
        out.put("advisoriesEnsured", advisoriesEnsured);
        out.put("wave", 169);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to publish CSAF advisories" : CUE);
        return out;
    }

    private void publishAllDrafts(UUID tenantId, String actor) {
        CsafAdvisoryExportService csaf = csafExportProvider.getIfAvailable();
        if (csaf == null) return;
        List<CsafAdvisoryEntity> all = tenantId == null
                ? advisoryRepository.findAllByOrderByCreatedAtDesc()
                : advisoryRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        for (CsafAdvisoryEntity adv : all) {
            if (!"PUBLISHED".equalsIgnoreCase(adv.getStatus())
                    && !"WITHDRAWN".equalsIgnoreCase(adv.getStatus())) {
                try {
                    csaf.publishAdvisory(adv.getId(),
                            Map.of("dryRun", false, "confirmAction", true), tenantId, actor);
                } catch (Exception ignored) { }
            }
        }
    }

    private void persistPublished(UUID tenantId, CsafAdvisoryEntity adv, String source, Instant now) {
        CsafPublicAdvisoryEntity e = publicRepository
                .findByTenantIdAndRemoteId(tenantId, adv.getRemoteId())
                .orElseGet(CsafPublicAdvisoryEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(now);
        }
        e.setTenantId(tenantId);
        e.setRemoteId(adv.getRemoteId());
        e.setAdvisoryId(adv.getTrackingId());
        e.setTitle(adv.getTitle());
        e.setSeverityCue(adv.getSeverity());
        e.setProductRemoteId(resolveProductRemoteId(adv.getProductId(), tenantId));
        e.setPublished(true);
        e.setDocumentJson(truncateDocument(adv.getDocumentJson()));
        e.setSource(source);
        e.setPublishedAt(adv.getPublishedAt() != null ? adv.getPublishedAt() : now);
        e.setUpdatedAt(now);
        publicRepository.save(e);
    }

    private String resolveProductRemoteId(UUID productId, UUID tenantId) {
        if (productId == null) return null;
        return productRepository.findById(productId)
                .map(CraProductEntity::getRemoteId)
                .orElse(null);
    }

    private String truncateDocument(String json) {
        if (json == null) return null;
        if (json.length() <= DOC_MAX) return json;
        return json.substring(0, DOC_MAX - 3) + "...";
    }

    private List<CsafAdvisoryEntity> publishedAdvisories(UUID tenantId) {
        List<CsafAdvisoryEntity> all = tenantId == null
                ? advisoryRepository.findAllByOrderByCreatedAtDesc()
                : advisoryRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        if (all.isEmpty() && tenantId != null) {
            all = advisoryRepository.findAllByOrderByCreatedAtDesc();
        }
        return all.stream()
                .filter(a -> "PUBLISHED".equalsIgnoreCase(a.getStatus()))
                .toList();
    }

    private List<CsafPublicAdvisoryEntity> publishedFor(UUID tenantId) {
        return tenantId == null
                ? publicRepository.findByPublishedTrueOrderByRemoteIdAsc()
                : publicRepository.findByTenantIdAndPublishedTrueOrderByRemoteIdAsc(tenantId);
    }

    private java.util.Optional<CsafPublicAdvisoryEntity> resolvePublished(String rid, UUID tenantId) {
        if (tenantId != null) {
            return publicRepository.findByTenantIdAndRemoteId(tenantId, rid)
                    .filter(CsafPublicAdvisoryEntity::isPublished)
                    .or(() -> publicRepository.findByRemoteId(rid).filter(CsafPublicAdvisoryEntity::isPublished));
        }
        return publicRepository.findByRemoteId(rid).filter(CsafPublicAdvisoryEntity::isPublished);
    }

    private List<CsafPublicAdvisoryEntity> rowsFor(UUID tenantId) {
        return tenantId == null
                ? publicRepository.findAllByOrderByRemoteIdAsc()
                : publicRepository.findByTenantIdOrderByRemoteIdAsc(tenantId);
    }

    private static Map<String, Object> listView(CsafPublicAdvisoryEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("remoteId", e.getRemoteId());
        m.put("advisoryId", e.getAdvisoryId());
        m.put("productRemoteId", e.getProductRemoteId());
        m.put("title", e.getTitle());
        m.put("severityCue", e.getSeverityCue());
        m.put("publishedAt", e.getPublishedAt() == null ? null : e.getPublishedAt().toString());
        return m;
    }

    private Object parseDocument(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Object.class);
        } catch (JsonProcessingException e) {
            return Map.of("truncated", true, "raw", json.length() > 512 ? json.substring(0, 512) + "…" : json);
        }
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int published, int upserted,
                           String detail, String actor) {
        CsafPublicAdvisorySyncRunEntity run = new CsafPublicAdvisorySyncRunEntity();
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
        List<CsafPublicAdvisorySyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (CsafPublicAdvisorySyncRunEntity r : runs) {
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
