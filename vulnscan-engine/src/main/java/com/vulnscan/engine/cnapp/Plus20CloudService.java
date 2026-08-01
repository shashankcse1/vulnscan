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

/** Wave 26 Plus-20 — cloud cues (1–5). */
@Service
public class Plus20CloudService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public Plus20CloudService(CloudAssetRepository assetRepository,
                              CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    /** 1) Message brokers publicly exposed. */
    public Map<String, Object> publicMessageBrokers(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "mq", "kafka", "msk", "rabbit", "servicebus", "pubsub", "sns", "sqs", "eventhub")) {
                continue;
            }
            boolean risky = a.isPublicExposure() || FortyPackSupport.metaHas(a, "publiclyaccessible\":true",
                    "0.0.0.0/0", "publicaccess", "endpointpublic");
            if (!risky) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("HIGH", "message broker / queue publicly reachable cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Public MQ/Kafka/queue endpoints from inventory — not live broker probe");
    }

    /** 2) Resources in default VPC / default network. */
    public Map<String, Object> defaultVpcResources(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.metaHas(a, "defaultvpc", "default-vpc", "isdefault\":true",
                    "vpc-default", "\"default\":true", "defaultnetwork")) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row(a.isPublicExposure() ? "HIGH" : "MEDIUM",
                    "asset in default VPC/network", FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Compute/network assets stamped as default-VPC — hygiene cue");
    }

    /** 3) CloudTrail / activity log not multi-region. */
    public Map<String, Object> trailNotMultiRegion(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "cloudtrail", "trail", "activity-log", "diagnostic", "audit-log")) {
                continue;
            }
            if (FortyPackSupport.metaHas(a, "ismultiregiontrail\":true", "multi-region\":true",
                    "multiregion\":true", "is_multi_region_trail\": true")) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("HIGH", "trail/activity-log lacking multi-region cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Audit trails without multi-region metadata — coverage cue");
    }

    /** 4) Backup vaults / plans without encryption or retention. */
    public Map<String, Object> backupVaultGaps(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "backup", "vault", "recovery", "backup-plan", "recovery-services")) {
                continue;
            }
            boolean weak = FortyPackSupport.metaHas(a, "encrypted\":false", "unencrypted", "retention\":0")
                    || !FortyPackSupport.metaHas(a, "encrypt", "kms", "retention", "lock");
            if (!weak) continue;
            if (items.size() >= cap) break;
            items.add(TwentyPackSupport.row("MEDIUM", "backup vault/plan missing encryption or retention cue",
                    FortyPackSupport.baseAsset(a)));
        }
        return TwentyPackSupport.out(items, tenantId,
                "Backup vaults/plans with weak encryption/retention metadata");
    }

    /** 5) Load balancers opening admin ports without WAF. */
    public Map<String, Object> lbAdminPortsNoWaf(int limit, UUID tenantId) {
        int cap = TwentyPackSupport.cap(limit);
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets(tenantId)) byId.put(a.getId(), a);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            if (!(rel.contains("opens:tcp/22") || rel.contains("opens:tcp/3389")
                    || rel.contains("opens:tcp/8443") || rel.contains("/6443"))) continue;
            CloudAssetEntity a = byId.getOrDefault(e.getToAssetId(), byId.get(e.getFromAssetId()));
            if (a == null) continue;
            if (!FortyPackSupport.typeHas(a, "elb", "alb", "nlb", "loadbalancer", "application-gateway", "lb")) {
                continue;
            }
            if (FortyPackSupport.metaHas(a, "waf", "webacl", "firewall")) continue;
            if (items.size() >= cap) break;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("relation", e.getRelation());
            row.put("severity", "CRITICAL");
            row.put("reason", "LB opens admin port without WAF cue");
            items.add(row);
        }
        return TwentyPackSupport.out(items, tenantId,
                "Load balancers with admin opens: ports and no WAF — graph cue");
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
