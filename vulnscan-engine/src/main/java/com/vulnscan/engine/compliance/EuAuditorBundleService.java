package com.vulnscan.engine.compliance;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.EuAuditorBundleEntity;
import com.vulnscan.core.entity.EuAuditorBundleSyncRunEntity;
import com.vulnscan.core.repository.EuAuditorBundleRepository;
import com.vulnscan.core.repository.EuAuditorBundleSyncRunRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.beans.factory.ObjectProvider;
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
 * Wave 164 — unified EU auditor sneakernet bundle lite.
 * Assembles JSON bundle from EU readiness + optional module summaries via ObjectProviders —
 * never fails whole bundle. Not GRC export SaaS / not eDelivery / not Stella Ops clone.
 */
@Service
public class EuAuditorBundleService {

    public static final String CUE =
            "EU auditor sneakernet bundle lite — not GRC export SaaS / not eDelivery / not Stella Ops clone";

    private static final int PAYLOAD_MAX = 16384;

    private final EuAuditorBundleRepository bundleRepository;
    private final EuAuditorBundleSyncRunRepository syncRunRepository;
    private final AuditService auditService;
    private final ObjectProvider<EuComplianceReadinessService> euReadinessProvider;
    private final ObjectProvider<CraDeclarationOfConformityService> docProvider;
    private final ObjectProvider<CraPublicTransparencyIndexService> publicIndexProvider;
    private final ObjectProvider<EuComplianceAlertService> alertsProvider;
    private final ObjectProvider<SignedEvidenceCapsuleService> capsuleProvider;
    private final ObjectProvider<Nis2AuthorityNotificationPackService> nis2PackProvider;
    private final ObjectProvider<DoraSupervisoryExportService> doraPackProvider;
    private final ObjectMapper mapper = new ObjectMapper();

    public EuAuditorBundleService(EuAuditorBundleRepository bundleRepository,
                                    EuAuditorBundleSyncRunRepository syncRunRepository,
                                    AuditService auditService,
                                    ObjectProvider<EuComplianceReadinessService> euReadinessProvider,
                                    ObjectProvider<CraDeclarationOfConformityService> docProvider,
                                    ObjectProvider<CraPublicTransparencyIndexService> publicIndexProvider,
                                    ObjectProvider<EuComplianceAlertService> alertsProvider,
                                    ObjectProvider<SignedEvidenceCapsuleService> capsuleProvider,
                                    ObjectProvider<Nis2AuthorityNotificationPackService> nis2PackProvider,
                                    ObjectProvider<DoraSupervisoryExportService> doraPackProvider) {
        this.bundleRepository = bundleRepository;
        this.syncRunRepository = syncRunRepository;
        this.auditService = auditService;
        this.euReadinessProvider = euReadinessProvider;
        this.docProvider = docProvider;
        this.publicIndexProvider = publicIndexProvider;
        this.alertsProvider = alertsProvider;
        this.capsuleProvider = capsuleProvider;
        this.nis2PackProvider = nis2PackProvider;
        this.doraPackProvider = doraPackProvider;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listBundles(UUID tenantId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        List<Map<String, Object>> items = new ArrayList<>();
        for (EuAuditorBundleEntity b : bundlesFor(tenantId)) {
            items.add(bundleView(b, false));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("wave", 164);
        out.put("cue", CUE);
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<EuAuditorBundleEntity> all = bundlesFor(tenantId);
        int draft = 0, ready = 0, exported = 0;
        for (EuAuditorBundleEntity b : all) {
            switch (nullToEmpty(b.getStatus()).toUpperCase(Locale.ROOT)) {
                case "READY" -> ready++;
                case "EXPORTED" -> exported++;
                default -> draft++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", all.size());
        out.put("draft", draft);
        out.put("ready", ready);
        out.put("exported", exported);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 164);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> generate(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        List<String> includeModules = parseModules(body);

        Map<String, Object> assembled = assembleBundle(tenantId, includeModules);
        Map<String, Object> summary = bundleSummary(assembled);

        if (dryRun) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("wouldCreate", true);
            out.put("sections", assembled.get("sections"));
            out.put("summary", summary);
            out.put("wave", 164);
            out.put("cue", "Would persist auditor bundle (dry-run)");
            return out;
        }

        Instant now = Instant.now();
        String remoteId = "eu-bundle-" + now.toEpochMilli();
        EuAuditorBundleEntity entity = new EuAuditorBundleEntity();
        entity.setId(UUID.randomUUID());
        entity.setTenantId(tenantId);
        entity.setRemoteId(remoteId);
        entity.setStatus("READY");
        entity.setSource("GENERATE");
        entity.setCreatedAt(now);

        String payloadJson = serializePayload(assembled);
        entity.setPayloadJson(payloadJson);
        entity.setSummaryJson(writeJson(summary));
        bundleRepository.save(entity);

        auditService.record("EU_AUDITOR_BUNDLE_GENERATE", actor, "EuAuditorBundle",
                entity.getId().toString(), "remoteId=" + remoteId, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", false);
        out.put("id", entity.getId().toString());
        out.put("remoteId", remoteId);
        out.put("status", entity.getStatus());
        out.put("payloadTruncated", payloadJson.length() >= PAYLOAD_MAX);
        out.put("sections", assembled.get("sections"));
        out.put("summary", summary);
        out.put("wave", 164);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> exportBundle(UUID id, UUID tenantId) {
        EuAuditorBundleEntity entity = requireBundle(id, tenantId);
        entity.setStatus("EXPORTED");
        bundleRepository.save(entity);

        Map<String, Object> payload = readPayload(entity.getPayloadJson());
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("id", entity.getId().toString());
        out.put("remoteId", entity.getRemoteId());
        out.put("status", entity.getStatus());
        out.put("exportedAt", Instant.now().toString());
        out.put("bundle", payload);
        out.put("summary", readJsonMap(entity.getSummaryJson()));
        out.put("wave", 164);
        out.put("cue", CUE);
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && body.get("dryRun") != null
                && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body == null || body.get("forceSeed") == null
                || Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));

        int created = 0;
        Map<String, Object> gen = Map.of("skipped", true);
        if (forceSeed && !dryRun) {
            gen = generate(Map.of("dryRun", false, "includeModules", List.of(
                    "euReadiness", "publicIndex", "alerts", "capsules", "nis2", "dora")), tenantId, actor);
            created = 1;
            recordRun(tenantId, "bundle-forceSeed", false, created, "lab bundle seeded", actor);
            auditService.record("EU_AUDITOR_BUNDLE_SYNC", actor, "EuAuditorBundleSyncRun", null,
                    "created=" + created, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("forceSeed", forceSeed);
        out.put("bundlesCreated", dryRun ? 0 : created);
        out.put("generate", gen);
        out.put("recentRuns", recentRuns(tenantId, 5));
        out.put("wave", 164);
        out.put("cue", dryRun ? "Sync dry-run — set dryRun:false to seed lab bundle" : CUE);
        return out;
    }

    private Map<String, Object> assembleBundle(UUID tenantId, List<String> modules) {
        Map<String, Object> sections = new LinkedHashMap<>();
        List<String> included = new ArrayList<>();
        List<String> skipped = new ArrayList<>();

        safeSection(sections, included, skipped, "euReadiness", modules,
                () -> euReadinessProvider.getIfAvailable() == null ? null
                        : euReadinessProvider.getIfAvailable().export(tenantId));
        safeSection(sections, included, skipped, "publicIndex", modules,
                () -> publicIndexProvider.getIfAvailable() == null ? null
                        : publicIndexProvider.getIfAvailable().summary(tenantId));
        safeSection(sections, included, skipped, "docSummary", modules,
                () -> docProvider.getIfAvailable() == null ? null
                        : docProvider.getIfAvailable().summary(tenantId));
        safeSection(sections, included, skipped, "alerts", modules,
                () -> alertsProvider.getIfAvailable() == null ? null
                        : alertsProvider.getIfAvailable().summary(tenantId));
        safeSection(sections, included, skipped, "capsules", modules,
                () -> capsuleProvider.getIfAvailable() == null ? null
                        : capsuleProvider.getIfAvailable().summary(tenantId));
        safeSection(sections, included, skipped, "nis2Packs", modules,
                () -> nis2PackProvider.getIfAvailable() == null ? null
                        : nis2PackProvider.getIfAvailable().summary(tenantId));
        safeSection(sections, included, skipped, "doraPacks", modules,
                () -> doraPackProvider.getIfAvailable() == null ? null
                        : doraPackProvider.getIfAvailable().summary(tenantId));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", "EU_AUDITOR_SNEAKERNET_BUNDLE");
        out.put("wave", 164);
        out.put("generatedAt", Instant.now().toString());
        out.put("includedModules", included);
        out.put("skippedModules", skipped);
        out.put("sections", sections);
        out.put("notGrcSaaS", true);
        out.put("cue", CUE);
        return out;
    }

    @FunctionalInterface
    private interface SectionSupplier {
        Map<String, Object> get();
    }

    private void safeSection(Map<String, Object> sections, List<String> included, List<String> skipped,
                             String key, List<String> modules, SectionSupplier supplier) {
        if (!modules.isEmpty() && !modules.contains(key)) {
            skipped.add(key + ":excluded");
            return;
        }
        try {
            Map<String, Object> data = supplier.get();
            if (data == null || data.isEmpty()) {
                skipped.add(key + ":unavailable");
            } else {
                sections.put(key, data);
                included.add(key);
            }
        } catch (Exception e) {
            skipped.add(key + ":error");
            sections.put(key + "Error", Map.of("message", e.getMessage() == null ? "error" : e.getMessage()));
        }
    }

    private Map<String, Object> bundleSummary(Map<String, Object> assembled) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("sectionCount", assembled.get("sections") instanceof Map<?, ?> m ? m.size() : 0);
        out.put("includedModules", assembled.get("includedModules"));
        out.put("skippedModules", assembled.get("skippedModules"));
        out.put("format", assembled.get("format"));
        return out;
    }

    private String serializePayload(Map<String, Object> assembled) {
        String json = writeJson(assembled);
        if (json.length() <= PAYLOAD_MAX) return json;
        Map<String, Object> truncated = new LinkedHashMap<>(assembled);
        truncated.put("payloadTruncated", true);
        truncated.put("originalBytes", json.length());
        if (truncated.get("sections") instanceof Map<?, ?> sections) {
            Map<String, Object> slim = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : sections.entrySet()) {
                slim.put(String.valueOf(e.getKey()), Map.of("present", true, "truncated", true));
            }
            truncated.put("sections", slim);
        }
        json = writeJson(truncated);
        if (json.length() > PAYLOAD_MAX) {
            json = json.substring(0, PAYLOAD_MAX - 1);
        }
        return json;
    }

    private EuAuditorBundleEntity requireBundle(UUID id, UUID tenantId) {
        EuAuditorBundleEntity entity = bundleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("bundle not found"));
        if (tenantId != null && entity.getTenantId() != null && !tenantId.equals(entity.getTenantId())) {
            throw new IllegalArgumentException("bundle not found");
        }
        return entity;
    }

    private List<EuAuditorBundleEntity> bundlesFor(UUID tenantId) {
        return tenantId == null
                ? bundleRepository.findAllByOrderByCreatedAtDesc()
                : bundleRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
    }

    private void recordRun(UUID tenantId, String mode, boolean dryRun, int created, String detail, String actor) {
        EuAuditorBundleSyncRunEntity run = new EuAuditorBundleSyncRunEntity();
        run.setId(UUID.randomUUID());
        run.setTenantId(tenantId);
        run.setMode(mode);
        run.setDryRun(dryRun);
        run.setBundlesCreated(created);
        run.setDetail(detail);
        run.setActor(actor);
        run.setCreatedAt(Instant.now());
        syncRunRepository.save(run);
    }

    private List<Map<String, Object>> recentRuns(UUID tenantId, int limit) {
        List<EuAuditorBundleSyncRunEntity> runs = tenantId == null
                ? syncRunRepository.findAllByOrderByCreatedAtDesc()
                : syncRunRepository.findByTenantIdOrderByCreatedAtDesc(tenantId);
        List<Map<String, Object>> out = new ArrayList<>();
        for (EuAuditorBundleSyncRunEntity r : runs) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", r.getId().toString());
            m.put("mode", r.getMode());
            m.put("dryRun", r.isDryRun());
            m.put("bundlesCreated", r.getBundlesCreated());
            m.put("createdAt", r.getCreatedAt() == null ? null : r.getCreatedAt().toString());
            out.add(m);
            if (out.size() >= limit) break;
        }
        return out;
    }

    private Map<String, Object> bundleView(EuAuditorBundleEntity b, boolean includePayload) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", b.getId().toString());
        m.put("remoteId", b.getRemoteId());
        m.put("status", b.getStatus());
        m.put("source", b.getSource());
        m.put("summary", readJsonMap(b.getSummaryJson()));
        m.put("payloadTruncated", b.getPayloadJson() != null && b.getPayloadJson().length() >= PAYLOAD_MAX);
        if (includePayload) m.put("payload", readPayload(b.getPayloadJson()));
        m.put("createdAt", b.getCreatedAt() == null ? null : b.getCreatedAt().toString());
        return m;
    }

    private static List<String> parseModules(Map<String, Object> body) {
        if (body == null || body.get("includeModules") == null) return List.of();
        Object raw = body.get("includeModules");
        if (raw instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object o : list) out.add(String.valueOf(o));
            return out;
        }
        return List.of();
    }

    private Map<String, Object> readPayload(String json) {
        if (json == null || json.isBlank()) return Map.of();
        try {
            return mapper.readValue(json, Map.class);
        } catch (Exception e) {
            return Map.of("parseError", true);
        }
    }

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

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
