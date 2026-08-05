package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuAuditorBundleEnrichmentEntity;
import com.vulnscan.core.entity.EuAuditorBundleEnrichmentSyncRunEntity;
import com.vulnscan.core.repository.EuAuditorBundleEnrichmentRepository;
import com.vulnscan.core.repository.EuAuditorBundleEnrichmentSyncRunRepository;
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
 * Wave 179 — EU auditor bundle SLA/trend enrichment deepen lite.
 * Attaches Wave 171 SLA-board-alert + Wave 177 trend-alert summaries onto a Wave 164
 * auditor sneakernet bundle so reviewers see live risk context alongside the export.
 * Not GRC export SaaS / not eDelivery.
 */
@Service
public class EuAuditorBundleEnrichmentService {

    public static final String CUE =
            "EU auditor bundle enrichment lite — not GRC export SaaS / not eDelivery";

    private static final int ENRICHMENT_JSON_MAX = 16384;

    private final EuAuditorBundleEnrichmentRepository enrichmentRepository;
    private final EuAuditorBundleEnrichmentSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuSlaBoardAlertService> slaAlertProvider;
    private final ObjectProvider<EuTrendAlertService> trendAlertProvider;
    private final ObjectProvider<EuAuditorBundleService> bundleServiceProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuAuditorBundleEnrichmentService(EuAuditorBundleEnrichmentRepository enrichmentRepository,
                                            EuAuditorBundleEnrichmentSyncRunRepository syncRunRepository,
                                            AuditService auditService,
                                            ObjectProvider<EuSlaBoardAlertService> slaAlertProvider,
                                            ObjectProvider<EuTrendAlertService> trendAlertProvider,
                                            ObjectProvider<EuAuditorBundleService> bundleServiceProvider) {
        this.enrichmentRepository = enrichmentRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.slaAlertProvider = slaAlertProvider;
        this.trendAlertProvider = trendAlertProvider;
        this.bundleServiceProvider = bundleServiceProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> list(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuAuditorBundleEnrichmentEntity e : enrichmentsFor(tenantId)) {
            items.add(enrichmentView(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 179);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuAuditorBundleEnrichmentEntity> all = enrichmentsFor(tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("latestBundleId", all.isEmpty() ? null : all.get(0).getBundleId().toString());
        out.put("latestStatus", all.isEmpty() ? null : all.get(0).getStatus());
        out.put("latestCreatedAt", all.isEmpty() || all.get(0).getCreatedAt() == null
                ? null : all.get(0).getCreatedAt().toString());
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 179);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> readiness(UUID tenantId) {
        EuAuditorBundleService bundleService = bundleServiceProvider.getIfAvailable();
        List<String> gaps = new ArrayList<>();
        if (bundleService == null) {
            gaps.add("EuAuditorBundleService unavailable");
        }
        if (slaAlertProvider.getIfAvailable() == null) {
            gaps.add("EuSlaBoardAlertService unavailable — SLA section will be empty");
        }
        if (trendAlertProvider.getIfAvailable() == null) {
            gaps.add("EuTrendAlertService unavailable — trend section will be empty");
        }
        if (enrichmentsFor(tenantId).isEmpty()) {
            gaps.add("No enrichment yet — run enrich or sync with forceSeed");
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("canEnrich", bundleService != null);
        out.put("enrichmentsTotal", enrichmentsFor(tenantId).size());
        out.put("gaps", gaps);
        out.put("gapCount", gaps.size());
        out.put("wave", 179);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> enrich(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = flag(body, "dryRun", false);
        boolean forceGenerate = flag(body, "forceGenerate", false);

        EuAuditorBundleService bundleService = bundleServiceProvider.getIfAvailable();
        if (bundleService == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("enriched", false);
            out.put("reason", "EuAuditorBundleService unavailable");
            out.put("wave", 179);
            out.put("cue", CUE);
            return out;
        }

        Map<String, Object> bundleView = resolveBundle(bundleService, tenantId, actor, forceGenerate);
        if (bundleView == null || bundleView.get("id") == null) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", dryRun);
            out.put("enriched", false);
            out.put("reason", "no auditor bundle available — run generate/sync first");
            out.put("wave", 179);
            out.put("cue", CUE);
            return out;
        }
        UUID bundleId = UUID.fromString(String.valueOf(bundleView.get("id")));

        EuSlaBoardAlertService slaService = slaAlertProvider.getIfAvailable();
        EuTrendAlertService trendService = trendAlertProvider.getIfAvailable();
        Map<String, Object> slaSummary = safeSummary(() -> slaService == null ? null : slaService.summary(tenantId));
        Map<String, Object> trendSummary = safeSummary(() -> trendService == null ? null : trendService.summary(tenantId));

        Map<String, Object> enrichment = new LinkedHashMap<>();
        enrichment.put("bundleId", bundleId.toString());
        enrichment.put("bundleRemoteId", bundleView.get("remoteId"));
        enrichment.put("bundleStatus", bundleView.get("status"));
        enrichment.put("sla", slaSummary);
        enrichment.put("trend", trendSummary);
        enrichment.put("generatedAt", Instant.now().toString());
        enrichment.put("wave", 179);
        enrichment.put("cue", CUE);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldEnrich", true);
            out.put("enrichment", enrichment);
            out.put("wave", 179);
            out.put("cue", "Would persist enrichment (dry-run)");
            return out;
        }

        EuAuditorBundleEnrichmentEntity entity = new EuAuditorBundleEnrichmentEntity();
        entity.setId(UUID.randomUUID());
        entity.setTenantId(tenantId);
        entity.setBundleId(bundleId);
        entity.setStatus("ENRICHED");
        entity.setEnrichmentJson(serializeEnrichment(enrichment));
        entity.setDetail("sla.open=" + slaSummary.getOrDefault("open", "?")
                + " trend.open=" + trendSummary.getOrDefault("open", "?"));
        entity.setCreatedAt(Instant.now());
        enrichmentRepository.save(entity);

        auditService.record("EU_AUDITOR_BUNDLE_ENRICH", actor, "EuAuditorBundleEnrichment",
                entity.getId().toString(), "bundle=" + bundleId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("enriched", true);
        out.put("id", entity.getId().toString());
        out.put("bundleId", bundleId.toString());
        out.put("enrichment", enrichment);
        out.put("wave", 179);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        if (forceSeed && !dryRun) {
            EuSlaBoardAlertService sla = slaAlertProvider.getIfAvailable();
            if (sla != null) {
                try {
                    sla.evaluate(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                } catch (Exception ignored) {
                    // best-effort seed — enrichment still proceeds with whatever summary is available
                }
            }
            EuTrendAlertService trend = trendAlertProvider.getIfAvailable();
            if (trend != null) {
                try {
                    trend.evaluate(Map.of("forceSeed", true, "dryRun", false), tenantId, actor);
                } catch (Exception ignored) {
                    // best-effort seed
                }
            }
        }

        Map<String, Object> enrichResult = Map.of("skipped", true);
        int created = 0;
        if (!dryRun) {
            enrichResult = enrich(Map.of("dryRun", false, "forceGenerate", forceSeed), tenantId, actor);
            created = Boolean.TRUE.equals(enrichResult.get("enriched")) ? 1 : 0;
            recordRun(tenantId, forceSeed ? "enrich-forceSeed" : "enrich-sync", false, created,
                    "enriched=" + created, actor);
            auditService.record("EU_AUDITOR_BUNDLE_ENRICHMENT_SYNC", actor, "EuAuditorBundleEnrichmentSyncRun",
                    null, "enriched=" + created, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("enrichmentsCreated", dryRun ? 0 : created);
        out.put("enrich", enrichResult);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 179);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to enrich latest bundle" : CUE);
        return out;
    }

    @FunctionalInterface
    private interface SummarySupplier {
        Map<String, Object> get();
    }

    private Map<String, Object> safeSummary(SummarySupplier supplier) {
        try {
            Map<String, Object> m = supplier.get();
            return m == null ? Map.of("available", false) : m;
        } catch (Exception e) {
            return Map.of("available", false, "error", e.getMessage() == null ? "error" : e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> resolveBundle(EuAuditorBundleService bundleService, UUID tenantId,
                                              String actor, boolean forceGenerate) {
        if (!forceGenerate) {
            Map<String, Object> listing = bundleService.listBundles(tenantId, 1);
            Object items = listing.get("items");
            if (items instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map<?, ?> m) {
                return (Map<String, Object>) m;
            }
        }
        Map<String, Object> gen = bundleService.generate(Map.of("dryRun", false), tenantId, actor);
        return gen;
    }

    private List<EuAuditorBundleEnrichmentEntity> enrichmentsFor(UUID tenantId) {
        return tenantId == null
                ? enrichmentRepository.findAllByOrderByCreatedAtDesc()
                : enrichmentRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int created, String detail, String actor) {
        EuAuditorBundleEnrichmentSyncRunEntity run = new EuAuditorBundleEnrichmentSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setEnrichmentsCreated(created);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuAuditorBundleEnrichmentSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuAuditorBundleEnrichmentSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("enrichmentsCreated", r.getEnrichmentsCreated());
            m.put("detail", r.getDetail());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> enrichmentView(EuAuditorBundleEnrichmentEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId().toString());
        m.put("tenantId", e.getTenantId() == null ? null : e.getTenantId().toString());
        m.put("bundleId", e.getBundleId().toString());
        m.put("status", e.getStatus());
        m.put("detail", e.getDetail());
        m.put("enrichment", readJsonMap(e.getEnrichmentJson()));
        m.put("createdAt", e.getCreatedAt() == null ? null : e.getCreatedAt().toString());
        return m;
    }

    private String serializeEnrichment(Map<String, Object> enrichment) {
        String json = writeJson(enrichment);
        if (json.length() <= ENRICHMENT_JSON_MAX) return json;
        return json.substring(0, ENRICHMENT_JSON_MAX - 1);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> readJsonMap(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of();
        }
    }

    private String writeJson(Object o) {
        try {
            return mapper.writeValueAsString(o);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    private static boolean flag(Map<String, Object> body, String key, boolean defaultValue) {
        if (body == null || !body.containsKey(key) || body.get(key) == null) return defaultValue;
        Object v = body.get(key);
        if (v instanceof Boolean b) return b;
        String s = String.valueOf(v).trim();
        if (s.isEmpty()) return defaultValue;
        return "true".equalsIgnoreCase(s) || "1".equals(s);
    }
}
