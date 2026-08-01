package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.AsmExposureSnapshotEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.AsmExposureSnapshotRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 24 Twenty Pack — cloud cues (1–5).
 */
@Service
public class TwentyCloudService {

    private final CloudAssetRepository assetRepository;
    private final AsmHistoryService asmHistoryService;
    private final AsmExposureSnapshotRepository snapshotRepository;

    public TwentyCloudService(CloudAssetRepository assetRepository,
                              AsmHistoryService asmHistoryService,
                              AsmExposureSnapshotRepository snapshotRepository) {
        this.assetRepository = assetRepository;
        this.asmHistoryService = asmHistoryService;
        this.snapshotRepository = snapshotRepository;
    }

    /** 1) Public DB without private-link cue. */
    public Map<String, Object> publicDbNoPrivateLink(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!a.isPublicExposure()) continue;
            if (!FortyPackSupport.typeHas(a, "rds", "sql", "cosmos", "cloudsql", "postgres", "mysql", "aurora", "database")) {
                continue;
            }
            if (FortyPackSupport.metaHas(a, "private-link", "privatelink", "privateendpoint",
                    "publiclyaccessible\":false", "publicly_accessible\":false")) {
                continue;
            }
            if (items.size() >= cap) continue;
            items.add(TwentyPackSupport.row("HIGH", "public database without private-link cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Public DB assets lacking private-link metadata — inventory cue, not live network probe");
    }

    /** 2) KMS/CMK without rotation. */
    public Map<String, Object> kmsKeyRotationMissing(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "kms", "keyvault", "cmk", "encryption-key", "customer-key")) continue;
            boolean rotated = FortyPackSupport.metaHas(a, "rotationenabled\":true", "auto-rotate", "rotation_enabled\":true",
                    "enablekeyrotation\":true");
            if (rotated) continue;
            if (items.size() >= cap) continue;
            items.add(TwentyPackSupport.row("MEDIUM", "KMS/CMK without rotation-enabled cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Key inventory missing rotation metadata — not live KMS API audit");
    }

    /** 3) Shared / public snapshots. */
    public Map<String, Object> sharedPublicSnapshots(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "snapshot", "ami", "image", "backup")) continue;
            boolean shared = a.isPublicExposure() || FortyPackSupport.metaHas(a, "public", "shared",
                    "launchpermission", "allusers", "community");
            if (!shared) continue;
            if (items.size() >= cap) continue;
            items.add(TwentyPackSupport.row("CRITICAL", "shared/public snapshot or AMI cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Shared/public snapshots from inventory metadata — not commercial ASM crawler");
    }

    /** 4) API Gateway / APIM without WAF. */
    public Map<String, Object> apiGwWithoutWaf(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "apigateway", "api-gateway", "apim", "cloudfront", "application-gateway")) {
                continue;
            }
            if (FortyPackSupport.metaHas(a, "waf", "webacl", "web-acl", "firewallpolicy")) continue;
            if (items.size() >= cap) continue;
            String sev = a.isPublicExposure() ? "HIGH" : "MEDIUM";
            items.add(TwentyPackSupport.row(sev, "API edge without WAF/web-ACL cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "API Gateway/APIM/CloudFront without WAF metadata — control-plane cue");
    }

    /** 5) Recently APPEARED high-risk ASM surfaces. */
    public Map<String, Object> asmAppearedHighRisk(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Map<String, Object> hist = asmHistoryService.history(30, Math.max(cap * 2, 40), tenantId);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> appeared = hist.get("appeared") instanceof List<?> l
                ? (List<Map<String, Object>>) l : List.of();
        List<Map<String, Object>> items = new ArrayList<>();
        for (Map<String, Object> row : appeared) {
            int risk = row.get("riskScore") instanceof Number n ? n.intValue() : 0;
            if (risk < 70) continue;
            if (items.size() >= cap) break;
            Map<String, Object> out = new LinkedHashMap<>(row);
            out.put("severity", risk >= 85 ? "CRITICAL" : "HIGH");
            out.put("reason", "APPEARED high-risk ASM surface vs prior snapshot");
            items.add(out);
        }
        // Fallback: newest batch high-risk public if no delta yet
        if (items.isEmpty()) {
            Instant since = Instant.now().minus(Duration.ofDays(14));
            List<AsmExposureSnapshotEntity> snaps = tenantId == null
                    ? snapshotRepository.findByCapturedAtAfterOrderByCapturedAtDesc(since)
                    : snapshotRepository.findByTenantIdAndCapturedAtAfterOrderByCapturedAtDesc(
                            TenantScope.normalize(tenantId), since);
            for (AsmExposureSnapshotEntity e : snaps) {
                if (!e.isPublicExposure() || e.getRiskScore() < 70) continue;
                if (items.size() >= cap) break;
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("assetId", e.getAssetId() == null ? null : e.getAssetId().toString());
                row.put("name", e.getAssetName());
                row.put("type", e.getAssetType());
                row.put("provider", e.getProvider());
                row.put("riskScore", e.getRiskScore());
                row.put("severity", e.getRiskScore() >= 85 ? "CRITICAL" : "HIGH");
                row.put("reason", "high-risk public surface in recent ASM snapshot");
                items.add(row);
            }
        }
        return TwentyPackSupport.out(items, tenantId,
                "Wave 23 ASM warehouse — APPEARED/high-risk surfaces (not commercial ASM SaaS)");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
