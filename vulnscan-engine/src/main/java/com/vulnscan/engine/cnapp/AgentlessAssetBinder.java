package com.vulnscan.engine.cnapp;

import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.tenant.TenantAssets;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Bind provider agentless resource IDs/ARNs to inventory assets (Phase A Wiz-style join).
 * Lookups/stubs honor {@link TenantScope#current()} when set by a scan job.
 */
@Component
public class AgentlessAssetBinder {

    private static final Pattern EC2 = Pattern.compile("(?i)(i-[0-9a-f]{8,17})");
    private static final Pattern VOL = Pattern.compile("(?i)(vol-[0-9a-f]{8,17})");
    private static final Pattern SNAP = Pattern.compile("(?i)(snap-[0-9a-f]{8,17})");
    private static final Pattern SG = Pattern.compile("(?i)(sg-[0-9a-f]{8,17})");
    private static final Pattern LAMBDA = Pattern.compile(
            "(?i)arn:aws:lambda:[a-z0-9-]+:\\d+:function:([a-zA-Z0-9-_]+)");
    private static final Pattern S3 = Pattern.compile("(?i)(?:arn:aws:s3:::|s3://)([a-z0-9.-]+)");
    private static final Pattern ECR = Pattern.compile(
            "(?i)(\\d+)\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com/([^:@\\s]+)");
    private static final Pattern ECS = Pattern.compile("(?i)arn:aws:ecs:[^:]+:\\d+:service/([^/]+)/([^\\s]+)");
    private static final Pattern EKS = Pattern.compile("(?i)arn:aws:eks:[^:]+:\\d+:cluster/([^\\s/]+)");
    private static final Pattern AZ_VM = Pattern.compile("(?i)/virtualMachines/([^/]+)");
    private static final Pattern AZ_STORAGE = Pattern.compile("(?i)/storageAccounts/([^/]+)");
    private static final Pattern GCP_GCE = Pattern.compile("(?i)/instances/([^/]+)$");
    private static final Pattern GCP_GCS = Pattern.compile("(?i)(?:storage\\.googleapis\\.com/|/buckets/)([^/\\s]+)");

    private final CloudAssetRepository assetRepository;

    public AgentlessAssetBinder(CloudAssetRepository assetRepository) {
        this.assetRepository = assetRepository;
    }

    public record BindResult(CloudAssetEntity asset, String matchKey, String matchReason, boolean createdStub) {}

    /**
     * Resolve inventory asset; optionally create a stub so unbound findings still graph-join later.
     */
    public BindResult bind(String provider, String resource, boolean createStubIfMissing) {
        if (resource == null || resource.isBlank()) return null;
        String p = provider == null ? "aws" : provider.toLowerCase(Locale.ROOT);
        Parsed ref = parse(p, resource);

        Optional<CloudAssetEntity> exact = TenantAssets.find(assetRepository, p, resource);
        if (exact.isPresent()) {
            return new BindResult(exact.get(), resource, "external-id-exact", false);
        }
        if (ref != null && ref.externalId != null) {
            Optional<CloudAssetEntity> byKey = TenantAssets.find(assetRepository, p, ref.externalId);
            if (byKey.isPresent()) {
                return new BindResult(byKey.get(), ref.externalId, ref.reason, false);
            }
            for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
                if (!p.equalsIgnoreCase(a.getProvider())) continue;
                if (ref.assetType != null && a.getAssetType() != null
                        && !a.getAssetType().toLowerCase(Locale.ROOT).contains(ref.assetType)) {
                    continue;
                }
                String name = a.getName() == null ? "" : a.getName();
                String ext = a.getExternalId() == null ? "" : a.getExternalId();
                if (name.equalsIgnoreCase(ref.nameHint) || ext.equalsIgnoreCase(ref.externalId)
                        || ext.toLowerCase(Locale.ROOT).endsWith("/" + ref.nameHint.toLowerCase(Locale.ROOT))
                        || ext.equalsIgnoreCase(ref.nameHint)) {
                    return new BindResult(a, ref.externalId, ref.reason + "+name", false);
                }
            }
        }

        CloudAssetEntity fuzzy = fuzzy(p, resource, ref);
        if (fuzzy != null) {
            return new BindResult(fuzzy, fuzzy.getExternalId(), "fuzzy", false);
        }

        if (!createStubIfMissing || ref == null) return null;
        CloudAssetEntity stub = new CloudAssetEntity();
        stub.setId(UUID.randomUUID());
        stub.setTenantId(TenantScope.writeKey());
        stub.setProvider(p);
        stub.setAssetType(ref.assetType == null ? "unknown" : ref.assetType);
        stub.setExternalId(ref.externalId);
        stub.setName(ref.nameHint == null ? ref.externalId : ref.nameHint);
        stub.setRegion(ref.region == null ? "" : ref.region);
        stub.setAccountId(ref.account == null ? "" : ref.account);
        stub.setMetadataJson("{\"agentlessStub\":true,\"sourceResource\":\""
                + resource.replace("\"", "") + "\"}");
        stub.setLastSeenAt(Instant.now());
        stub = assetRepository.save(stub);
        return new BindResult(stub, stub.getExternalId(), "stub-created", true);
    }

    public void stampAgentless(CloudAssetEntity asset, String source, String cve, String severity) {
        if (asset == null) return;
        com.fasterxml.jackson.databind.ObjectMapper om = new com.fasterxml.jackson.databind.ObjectMapper();
        Map<String, Object> tags = new LinkedHashMap<>();
        String existing = asset.getTagsJson() == null ? "" : asset.getTagsJson();
        try {
            if (existing.startsWith("{")) {
                com.fasterxml.jackson.databind.JsonNode n = om.readTree(existing);
                n.fields().forEachRemaining(e -> tags.put(e.getKey(),
                        e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString()));
            }
        } catch (Exception ignored) {
        }
        int count = 1;
        Object prev = tags.get("agentlessFindingCount");
        if (prev != null) {
            try {
                count = Integer.parseInt(String.valueOf(prev)) + 1;
            } catch (Exception e) {
                Matcher m = Pattern.compile("(\\d+)").matcher(String.valueOf(prev));
                if (m.find()) count = Integer.parseInt(m.group(1)) + 1;
            }
        }
        tags.put("agentless", true);
        tags.put("agentlessSource", source);
        tags.put("agentlessFindingCount", count);
        if (cve != null && !cve.isBlank()) tags.put("lastAgentlessCve", cve);
        if (severity != null) tags.put("lastAgentlessSeverity", severity);
        tags.put("agentlessBoundAt", Instant.now().toString());
        try {
            asset.setTagsJson(om.writeValueAsString(tags));
        } catch (Exception e) {
            asset.setTagsJson("{\"agentless\":true,\"agentlessFindingCount\":" + count + "}");
        }
        asset.setLastSeenAt(Instant.now());
        assetRepository.save(asset);
    }

    static Parsed parse(String provider, String resource) {
        String r = resource.trim();
        if ("aws".equals(provider)) {
            Matcher ec2 = EC2.matcher(r);
            if (ec2.find()) {
                return new Parsed("ec2", ec2.group(1), ec2.group(1), regionFromArn(r), accountFromArn(r), "ec2-instance-id");
            }
            Matcher vol = VOL.matcher(r);
            if (vol.find()) {
                return new Parsed("ebs-volume", vol.group(1), vol.group(1), regionFromArn(r), accountFromArn(r), "ebs-volume-id");
            }
            Matcher snap = SNAP.matcher(r);
            if (snap.find()) {
                return new Parsed("ebs-snapshot", snap.group(1), snap.group(1), regionFromArn(r), accountFromArn(r), "ebs-snapshot-id");
            }
            Matcher sg = SG.matcher(r);
            if (sg.find()) {
                return new Parsed("security-group", sg.group(1), sg.group(1), regionFromArn(r), accountFromArn(r), "sg-id");
            }
            Matcher lam = LAMBDA.matcher(r);
            if (lam.find()) {
                return new Parsed("lambda", r.contains("arn:") ? r : lam.group(1), lam.group(1),
                        regionFromArn(r), accountFromArn(r), "lambda-arn");
            }
            Matcher s3 = S3.matcher(r);
            if (s3.find()) {
                String bucket = s3.group(1);
                return new Parsed("s3", "s3://" + bucket, bucket, "global", accountFromArn(r), "s3-bucket");
            }
            Matcher ecr = ECR.matcher(r);
            if (ecr.find()) {
                String digest = ImageIdentity.extractDigest(r).orElse(null);
                if (digest != null) {
                    return new Parsed("container-image", digest, ecr.group(3), ecr.group(2), ecr.group(1), "ecr-digest");
                }
                String digestOrRepo = ecr.group(3);
                return new Parsed("container-image", r, digestOrRepo, ecr.group(2), ecr.group(1), "ecr-image");
            }
            String digOnly = ImageIdentity.extractDigest(r).orElse(null);
            if (digOnly != null) {
                return new Parsed("container-image", digOnly, digOnly, regionFromArn(r), accountFromArn(r), "image-digest");
            }
            Matcher ecs = ECS.matcher(r);
            if (ecs.find()) {
                return new Parsed("ecs-service", r, ecs.group(2), regionFromArn(r), accountFromArn(r), "ecs-service");
            }
            Matcher eks = EKS.matcher(r);
            if (eks.find()) {
                return new Parsed("eks", eks.group(1), eks.group(1), regionFromArn(r), accountFromArn(r), "eks-cluster");
            }
            if (r.startsWith("arn:aws:")) {
                String tail = r.contains("/") ? r.substring(r.lastIndexOf('/') + 1)
                        : r.substring(r.lastIndexOf(':') + 1);
                return new Parsed(guessAwsType(r), r, tail, regionFromArn(r), accountFromArn(r), "arn-tail");
            }
        }
        if ("azure".equals(provider)) {
            Matcher vm = AZ_VM.matcher(r);
            if (vm.find()) {
                return new Parsed("vm", r, vm.group(1), "", "", "azure-vm");
            }
            Matcher st = AZ_STORAGE.matcher(r);
            if (st.find()) {
                return new Parsed("storage", r, st.group(1), "", "", "azure-storage");
            }
            if (r.toLowerCase(Locale.ROOT).contains("/microsoft.containerService/managedclusters/")) {
                String name = r.substring(r.lastIndexOf('/') + 1);
                return new Parsed("aks", r, name, "", "", "azure-aks");
            }
        }
        if ("gcp".equals(provider)) {
            Matcher gce = GCP_GCE.matcher(r);
            if (gce.find()) {
                return new Parsed("gce", r, gce.group(1), "", "", "gcp-gce");
            }
            Matcher gcs = GCP_GCS.matcher(r);
            if (gcs.find()) {
                String b = gcs.group(1);
                return new Parsed("gcs", "gs://" + b, b, "global", "", "gcp-gcs");
            }
            if (r.contains("/clusters/")) {
                String name = r.substring(r.lastIndexOf('/') + 1);
                return new Parsed("gke", r, name, "", "", "gcp-gke");
            }
        }
        return null;
    }

    private CloudAssetEntity fuzzy(String provider, String resource, Parsed ref) {
        String r = resource.toLowerCase(Locale.ROOT);
        CloudAssetEntity best = null;
        int score = 0;
        for (CloudAssetEntity a : TenantAssets.list(assetRepository)) {
            if (!provider.equalsIgnoreCase(a.getProvider())) continue;
            int s = 0;
            String ext = a.getExternalId() == null ? "" : a.getExternalId().toLowerCase(Locale.ROOT);
            String name = a.getName() == null ? "" : a.getName().toLowerCase(Locale.ROOT);
            if (!ext.isBlank() && (r.contains(ext) || ext.contains(r))) s += 6;
            if (!name.isBlank() && name.length() > 2 && r.contains(name)) s += 4;
            if (ref != null && ref.nameHint != null && name.equalsIgnoreCase(ref.nameHint)) s += 8;
            if (ref != null && ref.assetType != null && a.getAssetType() != null
                    && a.getAssetType().toLowerCase(Locale.ROOT).contains(ref.assetType)) s += 2;
            if (ext.contains("/") && r.endsWith(ext.substring(ext.lastIndexOf('/') + 1))) s += 5;
            if (s > score) {
                score = s;
                best = a;
            }
        }
        return score >= 4 ? best : null;
    }

    private static String regionFromArn(String arn) {
        String[] p = arn.split(":");
        return p.length > 3 ? p[3] : "";
    }

    private static String accountFromArn(String arn) {
        String[] p = arn.split(":");
        return p.length > 4 ? p[4] : "";
    }

    private static String guessAwsType(String arn) {
        String a = arn.toLowerCase(Locale.ROOT);
        if (a.contains(":ec2:")) return "ec2";
        if (a.contains(":lambda:")) return "lambda";
        if (a.contains(":rds:")) return "rds";
        if (a.contains(":elasticloadbalancing:")) return "elb";
        if (a.contains(":ecs:")) return "ecs-service";
        if (a.contains(":eks:")) return "eks";
        if (a.contains(":s3")) return "s3";
        return "unknown";
    }

    record Parsed(String assetType, String externalId, String nameHint, String region, String account, String reason) {}
}
