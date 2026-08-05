package com.vulnscan.engine.cnapp;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.entity.AsmExposureSnapshotEntity;
import com.vulnscan.core.entity.AsmRetentionPolicyEntity;
import com.vulnscan.core.entity.AsmWarehouseAssetEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.AsmExposureSnapshotRepository;
import com.vulnscan.core.repository.AsmRetentionPolicyRepository;
import com.vulnscan.core.repository.AsmWarehouseAssetRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Wave 89 — ASM warehouse deepen lite (catalog / rollups / export / retention policy).
 * Not commercial ASM SaaS / internet crawler product.
 */
@Service
public class AsmWarehouseService {

    private static final int HIGH_RISK = 70;
    private static final int MAX_DAYS = 3650;

    private final AsmWarehouseAssetRepository warehouseRepository;
    private final AsmRetentionPolicyRepository retentionRepository;
    private final AsmExposureSnapshotRepository snapshotRepository;
    private final CloudAssetRepository cloudAssetRepository;
    private final AsmHistoryService asmHistoryService;
    private final VulnScanProperties properties;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();

    public AsmWarehouseService(AsmWarehouseAssetRepository warehouseRepository,
                               AsmRetentionPolicyRepository retentionRepository,
                               AsmExposureSnapshotRepository snapshotRepository,
                               CloudAssetRepository cloudAssetRepository,
                               AsmHistoryService asmHistoryService,
                               VulnScanProperties properties,
                               AuditService auditService) {
        this.warehouseRepository = warehouseRepository;
        this.retentionRepository = retentionRepository;
        this.snapshotRepository = snapshotRepository;
        this.cloudAssetRepository = cloudAssetRepository;
        this.asmHistoryService = asmHistoryService;
        this.properties = properties;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> summary(UUID tenantId) {
        List<AsmWarehouseAssetEntity> rows = rowsFor(tenantId);
        int publicCount = 0;
        int highRisk = 0;
        Instant oldest = null;
        Instant newest = null;
        for (AsmWarehouseAssetEntity e : rows) {
            if (e.isPublicExposure()) publicCount++;
            if (e.isPublicExposure() && e.getRiskScore() >= HIGH_RISK) highRisk++;
            if (e.getLastSeenAt() != null) {
                if (oldest == null || e.getLastSeenAt().isBefore(oldest)) oldest = e.getLastSeenAt();
                if (newest == null || e.getLastSeenAt().isAfter(newest)) newest = e.getLastSeenAt();
            }
        }
        AsmRetentionPolicyEntity policy = ensurePolicy(tenantId, null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("assets", rows.size());
        out.put("public", publicCount);
        out.put("highRiskPublic", highRisk);
        out.put("seedSource", warehouseRepository.countBySource("SEED"));
        out.put("derivedSource", warehouseRepository.countBySource("DERIVED"));
        out.put("snapshotRows", snapshotRepository.count());
        out.put("oldestSeenAt", oldest == null ? null : oldest.toString());
        out.put("newestSeenAt", newest == null ? null : newest.toString());
        out.put("retentionDays", policy.getRetentionDays());
        out.put("retentionEnabled", policy.isEnabled());
        out.put("cue", "ASM warehouse deepen lite — catalog/rollups/export (Wave 89); not commercial ASM SaaS");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> listAssets(UUID tenantId, String q, String provider, String tag,
                                          Boolean publicOnly, Integer minRisk, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        String prov = provider == null || provider.isBlank() ? null : provider.trim().toLowerCase(Locale.ROOT);
        String tagNeedle = tag == null || tag.isBlank() ? null : tag.trim().toLowerCase(Locale.ROOT);
        int min = minRisk == null ? 0 : Math.max(0, minRisk);
        List<Map<String, Object>> items = new ArrayList<>();
        for (AsmWarehouseAssetEntity e : rowsFor(tenantId)) {
            if (publicOnly != null && e.isPublicExposure() != publicOnly) continue;
            if (e.getRiskScore() < min) continue;
            if (prov != null && (e.getProvider() == null || !prov.equals(e.getProvider().toLowerCase(Locale.ROOT)))) {
                continue;
            }
            if (tagNeedle != null && !nullToEmpty(e.getTagsJson()).toLowerCase(Locale.ROOT).contains(tagNeedle)) {
                continue;
            }
            if (needle != null) {
                String hay = (e.getAssetName() + " " + nullToEmpty(e.getAssetType()) + " "
                        + nullToEmpty(e.getProvider()) + " " + nullToEmpty(e.getTagsJson()))
                        .toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            items.add(view(e));
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "ASM warehouse asset catalog (Wave 89)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> rollups(UUID tenantId, String by, int days, int limit) {
        int lim = Math.max(1, Math.min(limit, 100));
        String dim = by == null || by.isBlank() ? "provider" : by.trim().toLowerCase(Locale.ROOT);
        Instant since = Instant.now().minus(Duration.ofDays(Math.max(1, Math.min(days, MAX_DAYS))));
        Map<String, int[]> buckets = new LinkedHashMap<>();
        for (AsmWarehouseAssetEntity e : rowsFor(tenantId)) {
            if (e.getLastSeenAt() != null && e.getLastSeenAt().isBefore(since)) continue;
            List<String> keys = rollupKeys(e, dim);
            for (String key : keys) {
                int[] c = buckets.computeIfAbsent(key, k -> new int[3]);
                c[0]++; // assets
                if (e.isPublicExposure()) c[1]++;
                if (e.isPublicExposure() && e.getRiskScore() >= HIGH_RISK) c[2]++;
            }
        }
        List<Map<String, Object>> items = new ArrayList<>();
        buckets.entrySet().stream()
                .sorted(Comparator.<Map.Entry<String, int[]>>comparingInt(en -> -en.getValue()[1])
                        .thenComparing(Map.Entry::getKey))
                .limit(lim)
                .forEach(en -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("key", en.getKey());
                    row.put("assets", en.getValue()[0]);
                    row.put("public", en.getValue()[1]);
                    row.put("highRiskPublic", en.getValue()[2]);
                    items.add(row);
                });
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("by", dim);
        out.put("days", days);
        out.put("count", items.size());
        out.put("items", items);
        out.put("cue", "ASM warehouse rollups by " + dim + " (Wave 89)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> query(UUID tenantId, String q, int days, String batchId, int limit) {
        int lim = Math.max(1, Math.min(limit, 200));
        Instant since = Instant.now().minus(Duration.ofDays(Math.max(1, Math.min(days, MAX_DAYS))));
        String needle = q == null || q.isBlank() ? null : q.trim().toLowerCase(Locale.ROOT);
        UUID batch = null;
        if (batchId != null && !batchId.isBlank()) {
            try {
                batch = UUID.fromString(batchId.trim());
            } catch (Exception ignored) {
            }
        }
        List<Map<String, Object>> items = new ArrayList<>();
        List<AsmExposureSnapshotEntity> snaps = tenantId == null
                ? snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(since)
                : snapshotRepository.findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(
                        TenantScope.normalize(tenantId), since);
        for (AsmExposureSnapshotEntity s : snaps) {
            if (batch != null && !batch.equals(s.getBatchId())) continue;
            if (needle != null) {
                String hay = (nullToEmpty(s.getAssetName()) + " " + nullToEmpty(s.getAssetType()) + " "
                        + nullToEmpty(s.getProvider())).toLowerCase(Locale.ROOT);
                if (!hay.contains(needle)) continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("snapshotId", s.getId().toString());
            row.put("assetId", s.getAssetId() == null ? null : s.getAssetId().toString());
            row.put("name", s.getAssetName());
            row.put("type", s.getAssetType());
            row.put("provider", s.getProvider());
            row.put("public", s.isPublicExposure());
            row.put("riskScore", s.getRiskScore());
            row.put("batchId", s.getBatchId() == null ? null : s.getBatchId().toString());
            row.put("capturedAt", s.getCapturedAt() == null ? null : s.getCapturedAt().toString());
            items.add(row);
            if (items.size() >= lim) break;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", items.size());
        out.put("days", days);
        out.put("items", items);
        out.put("cue", "ASM warehouse snapshot query (Wave 89)");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(UUID tenantId, String format, int days, int limit) {
        Map<String, Object> listed = listAssets(tenantId, null, null, null, null, null,
                Math.max(1, Math.min(limit, 1000)));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> items = listed.get("items") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        String fmt = format == null ? "json" : format.trim().toLowerCase(Locale.ROOT);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("format", fmt);
        out.put("count", items.size());
        out.put("days", days);
        if ("csv".equals(fmt)) {
            StringBuilder csv = new StringBuilder("assetId,name,type,provider,public,riskScore,tags,lastSeenAt\n");
            for (Map<String, Object> row : items) {
                csv.append(csvCell(row.get("assetId"))).append(',')
                        .append(csvCell(row.get("name"))).append(',')
                        .append(csvCell(row.get("type"))).append(',')
                        .append(csvCell(row.get("provider"))).append(',')
                        .append(row.get("public")).append(',')
                        .append(row.get("riskScore")).append(',')
                        .append(csvCell(row.get("tags"))).append(',')
                        .append(csvCell(row.get("lastSeenAt"))).append('\n');
            }
            out.put("csv", csv.toString());
        } else {
            out.put("items", items);
        }
        out.put("cue", "ASM warehouse export lite (Wave 89)");
        return out;
    }

    @Transactional
    public Map<String, Object> sync(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean forceSeed = body != null && Boolean.parseBoolean(String.valueOf(body.get("forceSeed")));
        int days = 90;
        if (body != null && body.get("days") instanceof Number n) {
            days = Math.max(1, Math.min(n.intValue(), MAX_DAYS));
        }

        Instant since = Instant.now().minus(Duration.ofDays(days));
        List<AsmExposureSnapshotEntity> snaps = tenantId == null
                ? snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(since)
                : snapshotRepository.findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(
                        TenantScope.normalize(tenantId), since);

        String mode;
        List<Map<String, Object>> candidates = new ArrayList<>();
        if (!snaps.isEmpty()) {
            mode = "derive-snapshots";
            candidates.addAll(latestPerAsset(snaps, tenantId));
        } else if (forceSeed) {
            // try live capture from ranked inventory first
            try {
                Map<String, Object> captured = asmHistoryService.capture(tenantId);
                if (captured.get("rows") instanceof Number n && n.intValue() > 0) {
                    mode = "derive-after-capture";
                    snaps = tenantId == null
                            ? snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(since)
                            : snapshotRepository.findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(
                                    TenantScope.normalize(tenantId), since);
                    candidates.addAll(latestPerAsset(snaps, tenantId));
                } else {
                    mode = "forceSeed";
                    candidates.addAll(seedAssets());
                }
            } catch (Exception ex) {
                mode = "forceSeed";
                candidates.addAll(seedAssets());
            }
        } else {
            mode = "seed(no-snapshots)";
            candidates.addAll(seedAssets());
        }

        List<Map<String, Object>> upserted = new ArrayList<>();
        if (!dryRun) {
            String source = mode.startsWith("derive") ? "DERIVED" : "SEED";
            for (Map<String, Object> c : candidates) {
                upserted.add(view(upsert(tenantId, c, source)));
            }
            auditService.record("ASM_WAREHOUSE_SYNC", actor, "AsmWarehouseAsset", null,
                    "upserted=" + upserted.size() + " mode=" + mode, tenantId);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("mode", mode);
        out.put("checked", candidates.size());
        out.put("upserted", dryRun ? 0 : upserted.size());
        out.put("items", dryRun ? candidates : upserted);
        out.put("cue", dryRun
                ? "ASM warehouse sync dry-run — set dryRun:false; forceSeed for empty lab"
                : "ASM warehouse catalog synced");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> getRetentionPolicy(UUID tenantId) {
        AsmRetentionPolicyEntity p = ensurePolicy(tenantId, null);
        return policyView(p);
    }

    @Transactional
    public Map<String, Object> putRetentionPolicy(Map<String, Object> body, UUID tenantId, String actor) {
        AsmRetentionPolicyEntity p = ensurePolicy(tenantId, actor);
        if (body != null) {
            if (body.get("retentionDays") instanceof Number n) {
                p.setRetentionDays(Math.max(1, Math.min(n.intValue(), MAX_DAYS)));
            } else if (body.get("retentionDays") != null) {
                try {
                    p.setRetentionDays(Math.max(1, Math.min(
                            Integer.parseInt(String.valueOf(body.get("retentionDays"))), MAX_DAYS)));
                } catch (Exception ignored) {
                }
            }
            if (body.get("enabled") != null) {
                p.setEnabled(Boolean.parseBoolean(String.valueOf(body.get("enabled"))));
            }
        }
        p.setUpdatedBy(actor);
        p.setUpdatedAt(Instant.now());
        retentionRepository.save(p);
        auditService.record("ASM_RETENTION_POLICY_UPDATED", actor, "AsmRetentionPolicy",
                p.getId().toString(), "days=" + p.getRetentionDays(), tenantId);
        Map<String, Object> out = policyView(p);
        out.put("cue", "ASM retention policy updated");
        return out;
    }

    @Transactional
    public Map<String, Object> executeRetention(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body != null && Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        AsmRetentionPolicyEntity p = ensurePolicy(tenantId, actor);
        if (!p.isEnabled() && (body == null || !Boolean.parseBoolean(String.valueOf(body.get("force"))))) {
            return Map.of("executed", false, "reason", "policy disabled",
                    "cue", "Enable retention policy or pass force:true");
        }
        if (dryRun) {
            Instant cutoff = Instant.now().minus(Duration.ofDays(p.getRetentionDays()));
            long would = snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(
                    Instant.EPOCH).stream().filter(s -> s.getCapturedAt() != null
                    && s.getCapturedAt().isBefore(cutoff)).count();
            // simpler: reuse prune dry estimate via count of all then note cue
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("dryRun", true);
            out.put("retentionDays", p.getRetentionDays());
            out.put("cutoff", cutoff.toString());
            out.put("wouldDelete", would);
            out.put("cue", "Retention execute dry-run — set dryRun:false to prune snapshots");
            return out;
        }
        Map<String, Object> pruned = asmHistoryService.prune(p.getRetentionDays());
        p.setLastExecutedAt(Instant.now());
        p.setLastDeleted(pruned.get("deleted") instanceof Number n ? n.intValue() : 0);
        p.setUpdatedBy(actor);
        p.setUpdatedAt(Instant.now());
        retentionRepository.save(p);
        auditService.record("ASM_RETENTION_EXECUTED", actor, "AsmRetentionPolicy",
                p.getId().toString(), "deleted=" + p.getLastDeleted(), tenantId);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("executed", true);
        out.put("deleted", p.getLastDeleted());
        out.put("retentionDays", p.getRetentionDays());
        out.put("policy", policyView(p));
        out.put("cue", "ASM retention executed via warehouse policy (Wave 89)");
        return out;
    }

    private List<Map<String, Object>> latestPerAsset(List<AsmExposureSnapshotEntity> snaps, UUID tenantId) {
        Map<String, AsmExposureSnapshotEntity> latest = new LinkedHashMap<>();
        for (AsmExposureSnapshotEntity s : snaps) {
            String key = s.getAssetId() != null ? s.getAssetId().toString()
                    : (nullToEmpty(s.getAssetName()) + "|" + nullToEmpty(s.getProvider()));
            AsmExposureSnapshotEntity prev = latest.get(key);
            if (prev == null || (s.getCapturedAt() != null && prev.getCapturedAt() != null
                    && s.getCapturedAt().isAfter(prev.getCapturedAt()))) {
                latest.put(key, s);
            }
        }
        List<Map<String, Object>> out = new ArrayList<>();
        for (AsmExposureSnapshotEntity s : latest.values()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("assetId", s.getAssetId() == null ? UUID.randomUUID().toString() : s.getAssetId().toString());
            m.put("name", s.getAssetName() == null ? "asset" : s.getAssetName());
            m.put("type", s.getAssetType());
            m.put("provider", s.getProvider());
            m.put("public", s.isPublicExposure());
            m.put("riskScore", s.getRiskScore());
            m.put("openPortsJson", s.getOpenPortsJson());
            m.put("lastBatchId", s.getBatchId() == null ? null : s.getBatchId().toString());
            m.put("lastSeenAt", s.getCapturedAt() == null ? Instant.now().toString() : s.getCapturedAt().toString());
            m.put("tags", tagsFor(s.getAssetId()));
            out.add(m);
        }
        return out;
    }

    private String tagsFor(UUID assetId) {
        if (assetId == null) return "[]";
        Optional<CloudAssetEntity> a = cloudAssetRepository.findById(assetId);
        return a.map(CloudAssetEntity::getTagsJson).filter(t -> t != null && !t.isBlank()).orElse("[]");
    }

    private List<Map<String, Object>> seedAssets() {
        Object[][] rows = {
                {"11111111-1111-1111-1111-111111111101", "edge-alb-prod", "load_balancer", "aws", true, 85, "[\"env:prod\",\"tier:edge\"]"},
                {"11111111-1111-1111-1111-111111111102", "api-gateway", "api_gateway", "aws", true, 72, "[\"env:prod\",\"team:platform\"]"},
                {"11111111-1111-1111-1111-111111111103", "bastion-01", "instance", "aws", true, 90, "[\"env:prod\",\"admin\"]"},
                {"11111111-1111-1111-1111-111111111104", "internal-db", "rds", "aws", false, 40, "[\"env:prod\",\"data\"]"},
                {"11111111-1111-1111-1111-111111111105", "gce-web", "instance", "gcp", true, 68, "[\"env:stage\"]"},
        };
        List<Map<String, Object>> out = new ArrayList<>();
        Instant now = Instant.now();
        for (Object[] r : rows) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("assetId", r[0]);
            m.put("name", r[1]);
            m.put("type", r[2]);
            m.put("provider", r[3]);
            m.put("public", r[4]);
            m.put("riskScore", r[5]);
            m.put("openPortsJson", "[\"tcp/443\",\"tcp/80\"]");
            m.put("lastBatchId", null);
            m.put("lastSeenAt", now.toString());
            m.put("tags", r[6]);
            out.add(m);
        }
        return out;
    }

    private AsmWarehouseAssetEntity upsert(UUID tenantId, Map<String, Object> c, String source) {
        UUID assetId = UUID.fromString(String.valueOf(c.get("assetId")));
        AsmWarehouseAssetEntity e = (tenantId == null
                ? warehouseRepository.findByAssetId(assetId)
                : warehouseRepository.findByTenantIdAndAssetId(TenantScope.normalize(tenantId), assetId))
                .orElseGet(AsmWarehouseAssetEntity::new);
        if (e.getId() == null) {
            e.setId(UUID.randomUUID());
            e.setCreatedAt(Instant.now());
            e.setAssetId(assetId);
        }
        e.setTenantId(TenantScope.normalize(tenantId));
        e.setAssetName(String.valueOf(c.getOrDefault("name", assetId)));
        e.setAssetType(c.get("type") == null ? null : String.valueOf(c.get("type")));
        e.setProvider(c.get("provider") == null ? null : String.valueOf(c.get("provider")));
        e.setTagsJson(c.get("tags") == null ? "[]" : String.valueOf(c.get("tags")));
        e.setPublicExposure(Boolean.parseBoolean(String.valueOf(c.getOrDefault("public", false))));
        e.setRiskScore(c.get("riskScore") instanceof Number n ? n.intValue() : 0);
        e.setOpenPortsJson(c.get("openPortsJson") == null ? "[]" : String.valueOf(c.get("openPortsJson")));
        if (c.get("lastBatchId") != null && !String.valueOf(c.get("lastBatchId")).isBlank()
                && !"null".equals(String.valueOf(c.get("lastBatchId")))) {
            try {
                e.setLastBatchId(UUID.fromString(String.valueOf(c.get("lastBatchId"))));
            } catch (Exception ignored) {
            }
        }
        try {
            e.setLastSeenAt(Instant.parse(String.valueOf(c.get("lastSeenAt"))));
        } catch (Exception ex) {
            e.setLastSeenAt(Instant.now());
        }
        e.setSource(source);
        e.setUpdatedAt(Instant.now());
        return warehouseRepository.save(e);
    }

    private AsmRetentionPolicyEntity ensurePolicy(UUID tenantId, String actor) {
        UUID norm = TenantScope.normalize(tenantId);
        Optional<AsmRetentionPolicyEntity> existing = retentionRepository.findByTenantId(norm);
        if (existing.isPresent()) return existing.get();
        AsmRetentionPolicyEntity p = new AsmRetentionPolicyEntity();
        p.setId(UUID.randomUUID());
        p.setTenantId(norm);
        int configured = properties.getAsm() == null ? 365 : properties.getAsm().getRetentionDays();
        p.setRetentionDays(Math.max(1, Math.min(configured, MAX_DAYS)));
        p.setEnabled(true);
        p.setCreatedAt(Instant.now());
        p.setUpdatedAt(Instant.now());
        p.setUpdatedBy(actor);
        return retentionRepository.save(p);
    }

    private List<AsmWarehouseAssetEntity> rowsFor(UUID tenantId) {
        if (tenantId == null) return warehouseRepository.findAllByOrderByRiskScoreDescAssetNameAsc();
        List<AsmWarehouseAssetEntity> t =
                warehouseRepository.findByTenantIdOrderByRiskScoreDescAssetNameAsc(TenantScope.normalize(tenantId));
        if (!t.isEmpty()) return t;
        return warehouseRepository.findAllByOrderByRiskScoreDescAssetNameAsc();
    }

    private List<String> rollupKeys(AsmWarehouseAssetEntity e, String dim) {
        return switch (dim) {
            case "type", "asset_type" -> List.of(e.getAssetType() == null || e.getAssetType().isBlank()
                    ? "(none)" : e.getAssetType());
            case "tag", "tags" -> {
                List<String> tags = parseTags(e.getTagsJson());
                yield tags.isEmpty() ? List.of("(untagged)") : tags;
            }
            case "asset" -> List.of(e.getAssetName() == null ? "(unnamed)" : e.getAssetName());
            default -> List.of(e.getProvider() == null || e.getProvider().isBlank()
                    ? "(none)" : e.getProvider());
        };
    }

    private List<String> parseTags(String json) {
        if (json == null || json.isBlank()) return List.of();
        try {
            return mapper.readValue(json, new TypeReference<List<String>>() {});
        } catch (Exception e) {
            return List.of();
        }
    }

    private static Map<String, Object> view(AsmWarehouseAssetEntity e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", e.getId() == null ? null : e.getId().toString());
        m.put("assetId", e.getAssetId() == null ? null : e.getAssetId().toString());
        m.put("name", e.getAssetName());
        m.put("type", e.getAssetType());
        m.put("provider", e.getProvider());
        m.put("public", e.isPublicExposure());
        m.put("riskScore", e.getRiskScore());
        m.put("tags", e.getTagsJson());
        m.put("openPortsJson", e.getOpenPortsJson());
        m.put("lastBatchId", e.getLastBatchId() == null ? null : e.getLastBatchId().toString());
        m.put("lastSeenAt", e.getLastSeenAt() == null ? null : e.getLastSeenAt().toString());
        m.put("source", e.getSource());
        return m;
    }

    private static Map<String, Object> policyView(AsmRetentionPolicyEntity p) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", p.getId().toString());
        m.put("retentionDays", p.getRetentionDays());
        m.put("enabled", p.isEnabled());
        m.put("lastExecutedAt", p.getLastExecutedAt() == null ? null : p.getLastExecutedAt().toString());
        m.put("lastDeleted", p.getLastDeleted());
        m.put("updatedBy", p.getUpdatedBy());
        m.put("cue", "ASM warehouse retention policy (Wave 89)");
        return m;
    }

    private static String csvCell(Object v) {
        if (v == null) return "";
        String s = String.valueOf(v).replace("\"", "\"\"");
        if (s.contains(",") || s.contains("\"") || s.contains("\n")) return "\"" + s + "\"";
        return s;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
