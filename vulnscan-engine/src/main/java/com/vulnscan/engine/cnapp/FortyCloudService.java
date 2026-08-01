package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

/**
 * Wave 19 Forty Pack — cloud/data cues (1–10). Control-plane heuristics over inventory graph.
 */
@Service
public class FortyCloudService {

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;

    public FortyCloudService(CloudAssetRepository assetRepository,
                             CloudAssetEdgeRepository edgeRepository) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
    }

    /** 1) Public S3/blob without logging. */
    public Map<String, Object> publicStorageNoLogging(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!a.isPublicExposure()) continue;
            if (!FortyPackSupport.typeHas(a, "s3", "blob", "bucket", "storage", "gcs")) continue;
            boolean logging = FortyPackSupport.metaHas(a, "logging", "accesslog", "serveraccesslogging", "analytic");
            if (logging) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "HIGH");
            row.put("reason", "public storage without logging cue");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Public object stores lacking access-logging metadata — inventory cue, not CSPM SaaS");
    }

    /** 2) Unencrypted volumes / disks. */
    public Map<String, Object> unencryptedVolumes(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "ebs", "disk", "volume", "pd-", "managed-disk", "snapshot")) continue;
            boolean enc = FortyPackSupport.metaHas(a, "encrypted\":true", "encryption\":true", "\"encrypted\": true",
                    "cmk", "customer-managed", "sse-kms", "sse-s3");
            boolean unenc = FortyPackSupport.metaHas(a, "encrypted\":false", "encryption\":false", "unencrypted")
                    || (!enc && FortyPackSupport.metaHas(a, "encryption", "encrypted"));
            if (enc && !FortyPackSupport.metaHas(a, "encrypted\":false", "unencrypted")) continue;
            if (!unenc && enc) continue;
            if (!unenc && !FortyPackSupport.metaHas(a, "encrypt")) {
                // type match only — flag as medium when encryption key absent from metadata
                if (items.size() >= cap) continue;
                Map<String, Object> row = FortyPackSupport.baseAsset(a);
                row.put("severity", "MEDIUM");
                row.put("reason", "volume/disk without encryption evidence in metadata");
                items.add(row);
                continue;
            }
            if (!unenc) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "HIGH");
            row.put("reason", "unencrypted volume/disk cue");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Unencrypted volumes/disks from inventory metadata — not live disk scanners");
    }

    /** 3) Open security groups / wide opens. */
    public Map<String, Object> openSecurityGroups(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Set<UUID> scoped = assets(tenantId).stream().map(CloudAssetEntity::getId).collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        Map<UUID, CloudAssetEntity> byId = assets(tenantId).stream()
                .collect(Collectors.toMap(CloudAssetEntity::getId, a -> a, (x, y) -> x, LinkedHashMap::new));
        for (CloudAssetEdgeEntity e : edgeRepository.findAll()) {
            if (!scoped.contains(e.getFromAssetId()) && !scoped.contains(e.getToAssetId())) continue;
            String rel = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
            boolean wide = rel.contains("opens:all") || rel.contains("0.0.0.0") || rel.contains("/-1")
                    || rel.contains("opens:tcp/-1") || rel.endsWith("/0") || rel.contains(":0-65535");
            boolean admin = rel.contains("/22") || rel.contains("/3389") || rel.contains("/445");
            if (!(wide || (admin && rel.startsWith("opens:")))) continue;
            if (items.size() >= cap) continue;
            CloudAssetEntity a = byId.getOrDefault(e.getToAssetId(), byId.get(e.getFromAssetId()));
            Map<String, Object> row = a == null ? new LinkedHashMap<>() : FortyPackSupport.baseAsset(a);
            row.put("relation", e.getRelation());
            row.put("severity", wide ? "CRITICAL" : "HIGH");
            row.put("reason", wide ? "overly broad open" : "admin port open");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Wide / admin opens:proto/port edges — graph cue, not live packet capture");
    }

    /** 4) Stale public IPs / EIPs without owners. */
    public Map<String, Object> stalePublicIps(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(30));
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!a.isPublicExposure() && !FortyPackSupport.typeHas(a, "eip", "public-ip", "pip", "elasticip")) {
                continue;
            }
            if (!a.isPublicExposure() && !FortyPackSupport.typeHas(a, "eip", "public-ip", "pip", "elastic")) continue;
            boolean ipLike = FortyPackSupport.typeHas(a, "eip", "public-ip", "pip", "elastic", "address")
                    || a.isPublicExposure();
            if (!ipLike) continue;
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            List<String> owners = AttackPathRankerService.ownersFromTags(a.getTagsJson());
            if (seen.isAfter(cut) && !owners.isEmpty()) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("owners", owners);
            row.put("lastSeenAt", seen.toString());
            row.put("severity", owners.isEmpty() ? "HIGH" : "MEDIUM");
            row.put("reason", owners.isEmpty() ? "public exposure without owner" : "stale public asset");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Stale/unowned public IPs and internet-facing assets — inventory hygiene cue");
    }

    /** 5) Abandoned load balancers (no backend cue). */
    public Map<String, Object> abandonedLoadBalancers(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Set<UUID> hasBackend = edgeRepository.findAll().stream()
                .filter(e -> {
                    String r = e.getRelation() == null ? "" : e.getRelation().toLowerCase(Locale.ROOT);
                    return r.contains("targets") || r.contains("backend") || r.contains("routes-to")
                            || r.contains("forwards") || r.contains("member-of");
                })
                .map(CloudAssetEdgeEntity::getFromAssetId)
                .collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "elb", "alb", "nlb", "loadbalancer", "load-balancer",
                    "application-gateway", "lb")) continue;
            if (hasBackend.contains(a.getId())) continue;
            if (FortyPackSupport.metaHas(a, "targetcount\":0", "backends\":0", "\"targets\":[]")) {
                // explicit empty
            } else if (FortyPackSupport.metaHas(a, "target", "backend", "instance")) {
                continue;
            }
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "MEDIUM");
            row.put("reason", "LB without backend/target edge cue");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Load balancers without backend graph edges — may be orphaned cost");
    }

    /** 6) Wildcard IAM / over-permissive policies. */
    public Map<String, Object> wildcardIam(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "iam", "role", "policy", "user", "service-account",
                    "serviceaccount", "principal")) continue;
            String b = FortyPackSupport.blob(a);
            boolean wild = b.contains("\"*\"") || b.contains("action\":\"*\"") || b.contains("resource\":\"*\"")
                    || b.contains("administratoraccess") || b.contains("admin-of")
                    || b.contains(":\"*\"");
            if (!wild) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", b.contains("administrator") ? "CRITICAL" : "HIGH");
            row.put("reason", "wildcard / admin-equivalent policy cue");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Wildcard/admin IAM metadata cues — not live IAM Access Analyzer SaaS");
    }

    /** 7) Cross-region replication gaps on sensitive buckets. */
    public Map<String, Object> replicationGaps(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "s3", "blob", "bucket", "gcs", "storage")) continue;
            boolean sensitive = FortyPackSupport.metaHas(a, "pii", "phi", "pci", "secret", "classification")
                    || a.getCriticality() >= 4;
            if (!sensitive) continue;
            boolean repl = FortyPackSupport.metaHas(a, "replication", "crr", "geo-redundant", "grs", "ragrs");
            if (repl) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "MEDIUM");
            row.put("reason", "sensitive store without replication cue");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Sensitive storage lacking CRR/geo-redundant metadata — resilience cue");
    }

    /** 8) DNS / subdomain takeover heuristics. */
    public Map<String, Object> subdomainTakeoverRisk(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "dns", "route53", "cname", "domain", "zone", "record")) continue;
            boolean dangling = FortyPackSupport.metaHas(a, "dangling", "nxdomain", "no-target", "unclaimed",
                    "s3-website", "azurewebsites", "cloudfront", "github.io", "herokudns");
            boolean cname = FortyPackSupport.metaHas(a, "cname", "alias");
            if (!(dangling || (cname && FortyPackSupport.metaHas(a, "missing", "deleted", "notfound")))) {
                if (!(cname && a.isPublicExposure())) continue;
            }
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", dangling ? "HIGH" : "MEDIUM");
            row.put("reason", "dangling DNS / takeover heuristic");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "DNS dangling/CNAME takeover heuristics from inventory — not active DNS probing");
    }

    /** 9) Unused NAT / egress gateways. */
    public Map<String, Object> unusedNatGateways(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        Instant cut = Instant.now().minus(Duration.ofDays(14));
        List<Map<String, Object>> items = new ArrayList<>();
        for (CloudAssetEntity a : assets(tenantId)) {
            if (!FortyPackSupport.typeHas(a, "nat", "natgateway", "egress", "internet-gateway", "igw")) continue;
            Instant seen = a.getLastSeenAt() == null ? Instant.EPOCH : a.getLastSeenAt();
            boolean unusedMeta = FortyPackSupport.metaHas(a, "bytesout\":0", "unused", "idle", "flowcount\":0");
            if (!(unusedMeta || seen.isBefore(cut))) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = FortyPackSupport.baseAsset(a);
            row.put("severity", "LOW");
            row.put("reason", unusedMeta ? "idle egress metadata" : "stale NAT/IGW lastSeen");
            items.add(row);
        }
        return FortyPackSupport.out(items, tenantId,
                "Idle NAT/IGW cost cues from inventory — not VPC Flow Logs product");
    }

    /** 10) CloudTrail / activity-log coverage gaps. */
    public Map<String, Object> auditLogCoverageGaps(int limit, UUID tenantId) {
        int cap = FortyPackSupport.cap(limit);
        List<CloudAssetEntity> all = assets(tenantId);
        long trails = all.stream().filter(a -> FortyPackSupport.typeHas(a, "cloudtrail", "activity-log",
                "audit-log", "logging", "trail")).count();
        Set<String> accountsWithTrail = all.stream()
                .filter(a -> FortyPackSupport.typeHas(a, "cloudtrail", "activity-log", "trail", "diagnostic"))
                .map(a -> a.getAccountId() == null ? "" : a.getAccountId())
                .filter(s -> !s.isBlank())
                .collect(Collectors.toSet());
        List<Map<String, Object>> items = new ArrayList<>();
        Set<String> accounts = all.stream()
                .map(a -> a.getAccountId() == null ? "" : a.getAccountId())
                .filter(s -> !s.isBlank())
                .collect(Collectors.toCollection(java.util.LinkedHashSet::new));
        for (String acct : accounts) {
            if (accountsWithTrail.contains(acct)) continue;
            if (items.size() >= cap) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("accountId", acct);
            row.put("severity", "HIGH");
            row.put("reason", "no CloudTrail/activity-log asset in account");
            items.add(row);
        }
        Map<String, Object> out = FortyPackSupport.out(items, tenantId,
                "Accounts without trail/activity-log inventory assets — coverage cue");
        out.put("trailAssets", trails);
        out.put("accountsChecked", accounts.size());
        return out;
    }

    private List<CloudAssetEntity> assets(UUID tenantId) {
        return tenantId == null ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
    }
}
