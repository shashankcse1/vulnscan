package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 25 Next-20 Pack — cloud cues (1–5). Distinct from Forty/Twenty packs.
 */
@Service
public class Next20CloudService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public Next20CloudService(CloudAssetRepository assetRepository,
                              CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    /** 1) Public serverless / Lambda without auth cue. */
    public Map<String, Object> publicLambdaNoAuth(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "lambda", "function", "cloudfunction", "azurefunction", "faas")) continue;
            boolean pub = a.isPublicExposure() || FortyPackSupport.metaHas(a, "public", "functionurl", "authType\": \"NONE",
                    "authorizationtype\":\"none", "invokefunctionurl");
            if (!pub) continue;
            if (FortyPackSupport.metaHas(a, "authorizer", "iam", "cognito", "authType\": \"AWS_IAM", "authorizationtype\":\"aws_iam")) {
                continue;
            }
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("HIGH", "public function URL / invoke without auth cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Public Lambda/Functions lacking authorizer metadata — inventory cue");
    }

    /** 2) OpenSearch / Elasticsearch public or open ACL. */
    public Map<String, Object> openSearchPublic(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "opensearch", "elasticsearch", "elastic", "es-domain", "search")) continue;
            boolean risky = a.isPublicExposure() || FortyPackSupport.metaHas(a, "0.0.0.0/0", "publicaccess",
                    "open_to_world", "allowfrompublic");
            if (!risky) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("CRITICAL", "search domain publicly reachable cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "OpenSearch/ES public exposure from inventory — not live cluster probe");
    }

    /** 3) Cross-account / wide trust edges. */
    public Map<String, Object> crossAccountTrusts(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets(tenantId)) byId.put(a.getId(), a);
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            boolean trust = rel.contains("trusts") || rel.contains("assume") || rel.contains("cross-account")
                    || rel.contains("external-id") || rel.contains("sts:");
            boolean wide = rel.contains("*") || rel.contains("root") || rel.contains("anonymous");
            CloudAssetEntity from = byId.get(e.getFromAssetId());
            if (!trust && from != null && FortyPackSupport.typeHas(from, "role", "iam")
                    && FortyPackSupport.metaHas(from, "cross-account", "externalid", "principal\":\"*\"",
                    "\"aws\":\"*\"")) {
                trust = true;
            }
            if (!trust && !wide) continue;
            if (items.size() >= cap) break;
            CloudAssetEntity a = byId.getOrDefault(e.getFromAssetId(), byId.get(e.getToAssetId()));
            Map<String, Object> row = a == null ? new LinkedHashMap<>() : FortyPackSupport.baseAsset(a);
            row.put("relation", e.getRelation());
            row.put("severity", "HIGH");
            row.put("reason", "cross-account / wide trust edge cue");
            items.add(row);
        }
        // Also scan IAM role assets directly
        if (items.size() < cap) {
            for (CloudAssetEntity a : assets(tenantId)) {
                if (!FortyPackSupport.typeHas(a, "role", "iam-role", "assumerole")) continue;
                if (!FortyPackSupport.metaHas(a, "cross-account", "externalid", "sts:assumerole", "principal\":\"*\"")) {
                    continue;
                }
                if (items.stream().anyMatch(m -> a.getId().toString().equals(String.valueOf(m.get("assetId"))))) continue;
                if (items.size() >= cap) break;
                items.add(TwentyPackSupport.row("HIGH", "IAM role with cross-account/wide principal cue",
                        FortyPackSupport.baseAsset(a)));
            }
        }
        return TwentyPackSupport.out(items, tenantId,
                "Cross-account trust / AssumeRole graph cues — not live STS analysis");
    }

    /** 4) Unattached / idle EIPs. */
    public Map<String, Object> unattachedElasticIps(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "eip", "elasticip", "public-ip", "pip", "static-ip")) continue;
            boolean attached = FortyPackSupport.metaHas(a, "instanceid", "associated", "attached", "nic-", "allocation");
            boolean idle = FortyPackSupport.metaHas(a, "unattached", "available", "\"associationid\":null")
                    || (!attached && !a.isPublicExposure());
            // Flag EIP-type assets lacking association evidence
            if (attached && !FortyPackSupport.metaHas(a, "unattached", "available")) continue;
            if (!idle && attached) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("MEDIUM", "EIP / public IP without attachment cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Unattached elastic/public IPs from inventory metadata");
    }

    /** 5) Object storage without versioning. */
    public Map<String, Object> storageVersioningOff(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "s3", "blob", "bucket", "gcs", "storage")) continue;
            if (FortyPackSupport.metaHas(a, "versioning\": \"enabled", "versioning\":\"enabled",
                    "versioningenabled\":true", "\"status\":\"enabled\"")) continue;
            if (items.size() >= cap) break;
            String sev = a.isPublicExposure() ? "HIGH" : "MEDIUM";
            items.add(TwentyPackSupport.row(sev, "object store without versioning-enabled cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Buckets/blobs missing versioning metadata — not live CSPM API");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }

}
