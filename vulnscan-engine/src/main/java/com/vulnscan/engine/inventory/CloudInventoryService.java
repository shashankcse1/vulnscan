package com.vulnscan.engine.inventory;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.CloudAssetEdgeEntity;
import com.vulnscan.core.entity.CloudAssetEntity;
import com.vulnscan.core.repository.CloudAssetEdgeRepository;
import com.vulnscan.core.repository.CloudAssetRepository;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.tenant.TenantScope;
import com.vulnscan.engine.external.ProcessRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Multi-cloud asset inventory (Wiz-class graph): AWS / Azure / GCP via CLIs,
 * with exposure edges and CNAPP-style public-asset findings.
 */
@Service
public class CloudInventoryService {

    private static final Logger log = LoggerFactory.getLogger(CloudInventoryService.class);

    private static final ThreadLocal<UUID> INVENTORY_TENANT = new ThreadLocal<>();

    private final CloudAssetRepository assetRepository;
    private final CloudAssetEdgeRepository edgeRepository;
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public CloudInventoryService(CloudAssetRepository assetRepository,
                                 CloudAssetEdgeRepository edgeRepository,
                                 ProcessRunner processRunner) {
        this.assetRepository = assetRepository;
        this.edgeRepository = edgeRepository;
        this.processRunner = processRunner;
    }

    @Transactional
    public List<FindingDraft> inventory(String target, String profile) {
        return inventory(target, profile, null);
    }

    @Transactional
    public List<FindingDraft> inventory(String target, String profile, UUID tenantId) {
        INVENTORY_TENANT.set(TenantScope.normalize(tenantId));
        try {
            String lower = target.toLowerCase(Locale.ROOT).trim();
            if (lower.startsWith("aws")) {
                String region = lower.contains(":") ? lower.substring(lower.indexOf(':') + 1) : "us-east-1";
                return inventoryAws(region, profile);
            }
            if (lower.startsWith("azure")) {
                String sub = lower.contains(":") ? lower.substring(lower.indexOf(':') + 1) : "";
                return inventoryAzure(sub);
            }
            if (lower.startsWith("gcp")) {
                String project = lower.contains(":") ? lower.substring(lower.indexOf(':') + 1) : "";
                return inventoryGcp(project);
            }
            throw new IllegalArgumentException("CLOUD_INVENTORY target must be aws[:region], azure[:subscription], or gcp[:project]");
        } finally {
            INVENTORY_TENANT.remove();
        }
    }

    public Map<String, Object> graph() {
        return graph(null);
    }

    public Map<String, Object> graph(UUID tenantId) {
        List<CloudAssetEntity> assets = tenantId == null
                ? assetRepository.findAll()
                : assetRepository.findByTenantId(TenantScope.normalize(tenantId));
        java.util.Set<UUID> assetIds = new java.util.HashSet<>();
        for (CloudAssetEntity a : assets) assetIds.add(a.getId());
        List<CloudAssetEdgeEntity> edges = edgeRepository.findAll().stream()
                .filter(e -> assetIds.contains(e.getFromAssetId()) && assetIds.contains(e.getToAssetId()))
                .toList();
        Map<String, Long> byType = new TreeMap<>();
        Map<String, Long> byProvider = new TreeMap<>();
        long publicCount = 0;
        for (CloudAssetEntity a : assets) {
            byType.merge(a.getAssetType() == null ? "unknown" : a.getAssetType(), 1L, Long::sum);
            byProvider.merge(a.getProvider() == null ? "unknown" : a.getProvider(), 1L, Long::sum);
            if (a.isPublicExposure()) publicCount++;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("assetCount", assets.size());
        m.put("edgeCount", edges.size());
        m.put("publicAssets", publicCount);
        m.put("byType", byType);
        m.put("byProvider", byProvider);
        m.put("assets", assets.stream().limit(800).map(this::assetView).toList());
        m.put("edges", edges.stream().limit(2000).map(e -> Map.of(
                "from", e.getFromAssetId().toString(),
                "to", e.getToAssetId().toString(),
                "relation", e.getRelation()
        )).toList());
        m.put("exposurePaths", exposurePaths(assets, edges));
        return m;
    }

    private List<Map<String, Object>> exposurePaths(List<CloudAssetEntity> assets, List<CloudAssetEdgeEntity> edges) {
        Map<UUID, CloudAssetEntity> byId = new LinkedHashMap<>();
        for (CloudAssetEntity a : assets) byId.put(a.getId(), a);
        List<Map<String, Object>> paths = new ArrayList<>();
        for (CloudAssetEntity a : assets) {
            if (!a.isPublicExposure()) continue;
            if (paths.size() >= 50) break;
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("assetId", a.getId().toString());
            p.put("name", a.getName());
            p.put("type", a.getAssetType());
            p.put("provider", a.getProvider());
            p.put("path", List.of("internet", a.getAssetType(), a.getName()));
            p.put("risk", "HIGH");
            paths.add(p);
        }
        return paths;
    }

    private List<FindingDraft> inventoryAws(String region, String profile) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!processRunner.commandExists("aws")) {
            findings.add(info("AWS CLI missing — cloud inventory skipped", "Install awscli"));
            return findings;
        }
        Instant runStart = Instant.now();
        int assetKeys = 0;
        JsonNode caller = awsJson(region, profile, List.of("sts", "get-caller-identity"));
        String account = caller == null ? "unknown" : caller.path("Account").asText("unknown");
        UUID accountId = upsert(findings, "aws", "account", account, account, region, account, false, "{}");
        assetKeys++;

        Map<String, UUID> sgIds = new LinkedHashMap<>();
        Map<UUID, List<String>> instanceSgs = new LinkedHashMap<>();
        Map<String, List<String>> sgOpenPorts = new LinkedHashMap<>();

        // EC2 + all security groups
        JsonNode instances = awsJson(region, profile, List.of("ec2", "describe-instances"));
        if (instances != null) {
            for (JsonNode res : instances.path("Reservations")) {
                for (JsonNode inst : res.path("Instances")) {
                    String iid = inst.path("InstanceId").asText();
                    boolean pub = !inst.path("PublicIpAddress").asText("").isBlank();
                    // capture AMI + instance profile for code-to-cloud / CIEM assumes
                    Map<String, Object> meta = new LinkedHashMap<>();
                    meta.put("instance", inst);
                    String imageId = inst.path("ImageId").asText("");
                    if (!imageId.isBlank()) meta.put("imageId", imageId);
                    String profileArn = inst.path("IamInstanceProfile").path("Arn").asText("");
                    if (!profileArn.isBlank()) meta.put("iamInstanceProfileArn", profileArn);
                    String metaJson;
                    try {
                        metaJson = mapper.writeValueAsString(meta);
                    } catch (Exception e) {
                        metaJson = inst.toString();
                    }
                    UUID id = upsert(findings, "aws", "ec2", iid, iid, region, account, pub, metaJson);
                    link(accountId, id, "contains");
                    assetKeys++;
                    assetKeys += linkEc2InstanceProfile(findings, region, profile, account, id, profileArn);
                    for (JsonNode bdm : inst.path("BlockDeviceMappings")) {
                        String volId = bdm.path("Ebs").path("VolumeId").asText("");
                        if (volId.isBlank()) continue;
                        Map<String, Object> vm = new LinkedHashMap<>();
                        vm.put("kind", "ebs-volume");
                        vm.put("instanceId", iid);
                        vm.put("deviceName", bdm.path("DeviceName").asText(""));
                        vm.put("ebs", bdm.path("Ebs"));
                        String vMeta;
                        try {
                            vMeta = mapper.writeValueAsString(vm);
                        } catch (Exception e) {
                            vMeta = "{\"instanceId\":\"" + iid + "\"}";
                        }
                        UUID vol = upsert(findings, "aws", "ebs-volume", volId, volId, region, account, false, vMeta);
                        link(vol, id, "attached-to");
                        assetKeys++;
                    }
                    List<String> attached = new ArrayList<>();
                    for (JsonNode sg : inst.path("SecurityGroups")) {
                        String sgId = sg.path("GroupId").asText("");
                        if (sgId.isBlank()) continue;
                        attached.add(sgId);
                        UUID sgUuid = upsert(findings, "aws", "security-group", sgId, sg.path("GroupName").asText(sgId),
                                region, account, false, sg.toString());
                        sgIds.put(sgId, sgUuid);
                        link(id, sgUuid, "uses-sg");
                        assetKeys++;
                    }
                    instanceSgs.put(id, attached);
                    if (pub) {
                        findings.add(assetFinding("Public EC2 instance: " + iid, Severity.HIGH, iid,
                                "Instance has a public IP — internet-reachable compute."));
                    }
                }
            }
        }
        JsonNode sgs = awsJson(region, profile, List.of("ec2", "describe-security-groups"));
        if (sgs != null) {
            for (JsonNode sg : sgs.path("SecurityGroups")) {
                String sgId = sg.path("GroupId").asText();
                UUID sgUuid = upsert(findings, "aws", "security-group", sgId, sg.path("GroupName").asText(sgId),
                        region, account, false, sg.toString());
                sgIds.put(sgId, sgUuid);
                link(accountId, sgUuid, "contains");
                assetKeys++;
                List<String> openPorts = new ArrayList<>();
                for (JsonNode perm : sg.path("IpPermissions")) {
                    boolean world = false;
                    for (JsonNode range : perm.path("IpRanges")) {
                        if ("0.0.0.0/0".equals(range.path("CidrIp").asText())) {
                            world = true;
                            break;
                        }
                    }
                    if (!world) continue;
                    String proto = perm.path("IpProtocol").asText("tcp");
                    if ("-1".equals(proto)) proto = "all";
                    String from = perm.path("FromPort").asText("all");
                    String to = perm.path("ToPort").asText(from);
                    String portRel = "opens:" + proto + "/" + from + (from.equals(to) ? "" : "-" + to);
                    openPorts.add(portRel);
                    findings.add(assetFinding("SG open to world: " + sgId, Severity.CRITICAL, sgId,
                            "Inbound 0.0.0.0/0 on " + portRel));
                }
                if (!openPorts.isEmpty()) sgOpenPorts.put(sgId, openPorts);
            }
        }
        // Membership-aware SG → port → instance edges
        for (Map.Entry<UUID, List<String>> e : instanceSgs.entrySet()) {
            UUID instId = e.getKey();
            for (String sgId : e.getValue()) {
                UUID sgUuid = sgIds.get(sgId);
                if (sgUuid == null) continue;
                List<String> ports = sgOpenPorts.getOrDefault(sgId, List.of());
                for (String portRel : ports) {
                    link(sgUuid, instId, portRel);
                    link(sgUuid, instId, "exposed-by-sg");
                }
            }
        }

        assetKeys += inventoryAwsS3(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsTyped(findings, region, profile, account, accountId, "rds",
                List.of("rds", "describe-db-instances"), "DBInstances", "DBInstanceIdentifier", "DbiResourceId",
                n -> n.path("PubliclyAccessible").asBoolean(false), true, "PUBLIC_DB");
        assetKeys += inventoryAwsTyped(findings, region, profile, account, accountId, "elb",
                List.of("elbv2", "describe-load-balancers"), "LoadBalancers", "LoadBalancerName", "LoadBalancerArn",
                n -> "internet-facing".equalsIgnoreCase(n.path("Scheme").asText()), true, "PUBLIC_ELB");
        assetKeys += inventoryAwsEbsSnapshots(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsEcr(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsLambda(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsEks(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsEcs(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsIamRoles(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsSecretsAndKms(findings, region, profile, account, accountId);
        assetKeys += inventoryAwsVpcTopology(findings, region, profile, account, accountId);
        JsonNode apis = awsJson(region, profile, List.of("apigatewayv2", "get-apis"));
        if (apis != null) {
            for (JsonNode api : apis.path("Items")) {
                String name = api.path("Name").asText(api.path("ApiId").asText());
                String apiId = api.path("ApiId").asText();
                boolean pub = "INTERNET".equalsIgnoreCase(api.path("ProtocolType").asText())
                        || !api.path("ApiEndpoint").asText("").isBlank();
                UUID id = upsert(findings, "aws", "api-gateway", apiId, name, region, account, pub, api.toString());
                link(accountId, id, "contains");
                assetKeys++;
                if (pub) {
                    findings.add(assetFinding("Internet API Gateway: " + name, Severity.HIGH, apiId,
                            "API endpoint is internet-reachable."));
                }
            }
        }
        JsonNode iamUsers = awsJson(region, profile, List.of("iam", "list-users"));
        if (iamUsers != null) {
            int n = 0;
            for (JsonNode u : iamUsers.path("Users")) {
                if (n++ >= 100) break;
                String name = u.path("UserName").asText();
                UUID id = upsert(findings, "aws", "iam-user", name, name, "global", account, false, u.toString());
                link(accountId, id, "contains");
                assetKeys++;
            }
        }
        JsonNode vpcs = awsJson(region, profile, List.of("ec2", "describe-vpcs"));
        if (vpcs != null) {
            for (JsonNode v : vpcs.path("Vpcs")) {
                String vpcId = v.path("VpcId").asText();
                UUID id = upsert(findings, "aws", "vpc", vpcId, vpcId, region, account, false, v.toString());
                link(accountId, id, "contains");
                assetKeys++;
            }
        }

        findings.addAll(detectDrift("aws", account, region, runStart));
        findings.add(info("AWS inventory complete: " + assetKeys + " asset keys",
                "EC2(+EBS attached-to), snapshots, SG, S3, RDS, ELB, ECR digests, Lambda images, EKS, ECS digests, API Gateway, IAM, VPC indexed."));
        return findings;
    }

    private int inventoryAwsEbsSnapshots(List<FindingDraft> findings, String region, String profile,
                                         String account, UUID accountId) {
        JsonNode snaps = awsJson(region, profile, List.of(
                "ec2", "describe-snapshots", "--owner-ids", "self", "--max-results", "40"));
        if (snaps == null) return 0;
        int keys = 0;
        int n = 0;
        for (JsonNode s : snaps.path("Snapshots")) {
            if (n++ >= 40) break;
            String snapId = s.path("SnapshotId").asText("");
            if (snapId.isBlank()) continue;
            String srcVol = s.path("VolumeId").asText("");
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("kind", "ebs-snapshot");
            meta.put("encrypted", s.path("Encrypted").asBoolean(false));
            meta.put("volumeId", srcVol);
            meta.put("raw", s);
            String metaJson;
            try {
                metaJson = mapper.writeValueAsString(meta);
            } catch (Exception e) {
                metaJson = s.toString();
            }
            UUID snapUuid = upsert(findings, "aws", "ebs-snapshot", snapId,
                    s.path("Description").asText(snapId), region, account, false, metaJson);
            link(accountId, snapUuid, "contains");
            keys++;
            if (!srcVol.isBlank()) {
                UUID vol = upsert(findings, "aws", "ebs-volume", srcVol, srcVol, region, account, false,
                        "{\"kind\":\"ebs-volume\",\"fromSnapshot\":\"" + snapId + "\"}");
                link(snapUuid, vol, "snapshot-of");
                keys++;
            }
            if (!s.path("Encrypted").asBoolean(false)) {
                findings.add(assetFinding("Unencrypted EBS snapshot: " + snapId, Severity.HIGH, snapId,
                        "Snapshot is not encrypted at rest."));
                findings.get(findings.size() - 1).setSubCategory("SNAPSHOT_UNENCRYPTED");
            }
        }
        return keys;
    }

    private int inventoryAwsEcr(List<FindingDraft> findings, String region, String profile,
                                String account, UUID accountId) {
        JsonNode repos = awsJson(region, profile, List.of("ecr", "describe-repositories", "--max-results", "40"));
        if (repos == null) return 0;
        int keys = 0;
        int repoN = 0;
        for (JsonNode repo : repos.path("repositories")) {
            if (repoN++ >= 20) break;
            String name = repo.path("repositoryName").asText("");
            String uri = repo.path("repositoryUri").asText(name);
            String arn = repo.path("repositoryArn").asText(uri);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("repository", repo);
            meta.put("repositoryUri", uri);
            String metaJson;
            try {
                metaJson = mapper.writeValueAsString(meta);
            } catch (Exception e) {
                metaJson = repo.toString();
            }
            UUID repoId = upsert(findings, "aws", "container-registry", arn, name, region, account, false, metaJson);
            link(accountId, repoId, "contains");
            keys++;
            JsonNode imgs = awsJson(region, profile, List.of(
                    "ecr", "describe-images", "--repository-name", name, "--max-results", "25"));
            if (imgs == null) continue;
            int imgN = 0;
            for (JsonNode d : imgs.path("imageDetails")) {
                if (imgN++ >= 12) break;
                String digest = d.path("imageDigest").asText("").toLowerCase(Locale.ROOT);
                if (digest.isBlank()) continue;
                List<String> tags = new ArrayList<>();
                for (JsonNode t : d.path("imageTags")) tags.add(t.asText());
                Map<String, Object> im = new LinkedHashMap<>();
                im.put("imageDigest", digest);
                im.put("repository", name);
                im.put("repositoryUri", uri);
                im.put("tags", tags);
                im.put("imagePushedAt", d.path("imagePushedAt").asText(""));
                String display = uri + (tags.isEmpty() ? "@" + digest : ":" + tags.get(0));
                String imgMeta;
                try {
                    imgMeta = mapper.writeValueAsString(im);
                } catch (Exception e) {
                    imgMeta = "{\"imageDigest\":\"" + digest + "\"}";
                }
                UUID imgId = upsert(findings, "aws", "container-image", digest, display, region, account, false, imgMeta);
                link(repoId, imgId, "contains-image");
                keys++;
            }
        }
        return keys;
    }

    private int linkEc2InstanceProfile(List<FindingDraft> findings, String region, String profile,
                                        String account, UUID ec2Id, String profileArn) {
        if (profileArn == null || profileArn.isBlank()) return 0;
        String profileName = profileArn.contains("/")
                ? profileArn.substring(profileArn.lastIndexOf('/') + 1) : profileArn;
        JsonNode ip = awsJson(region, profile,
                List.of("iam", "get-instance-profile", "--instance-profile-name", profileName));
        if (ip == null) return 0;
        int keys = 0;
        for (JsonNode role : ip.path("InstanceProfile").path("Roles")) {
            String roleArn = role.path("Arn").asText("");
            String roleName = role.path("RoleName").asText(roleArn);
            if (roleArn.isBlank()) continue;
            UUID roleId = upsert(findings, "aws", "iam-role", roleArn, roleName, "global", account, false,
                    role.toString());
            link(ec2Id, roleId, "assumes");
            keys++;
        }
        return keys;
    }

    private int inventoryAwsLambda(List<FindingDraft> findings, String region, String profile,
                                   String account, UUID accountId) {
        JsonNode root = awsJson(region, profile, List.of("lambda", "list-functions"));
        if (root == null) return 0;
        int keys = 0;
        int n = 0;
        for (JsonNode fn : root.path("Functions")) {
            if (n++ >= 80) break;
            String name = fn.path("FunctionName").asText();
            String arn = fn.path("FunctionArn").asText(name);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("function", fn);
            String packageType = fn.path("PackageType").asText("Zip");
            String imageUri = fn.path("Code").path("ImageUri").asText("");
            if (imageUri.isBlank() && "Image".equalsIgnoreCase(packageType)) {
                JsonNode cfg = awsJson(region, profile,
                        List.of("lambda", "get-function", "--function-name", name));
                if (cfg != null) {
                    imageUri = cfg.path("Code").path("ImageUri").asText("");
                    meta.put("code", cfg.path("Code"));
                }
            }
            String digest = extractDigest(imageUri);
            if (digest.isBlank() && !imageUri.isBlank() && imageUri.contains(".dkr.ecr.")) {
                digest = resolveEcrDigest(region, profile, imageUri);
            }
            if (!digest.isBlank()) meta.put("imageDigest", digest);
            if (!imageUri.isBlank()) meta.put("imageUri", imageUri);
            String roleArn = fn.path("Role").asText("");
            String metaJson;
            try {
                metaJson = mapper.writeValueAsString(meta);
            } catch (Exception e) {
                metaJson = fn.toString();
            }
            UUID id = upsert(findings, "aws", "lambda", arn, name, region, account, false, metaJson);
            link(accountId, id, "contains");
            keys++;
            if (!roleArn.isBlank()) {
                UUID roleId = upsert(findings, "aws", "iam-role", roleArn,
                        roleArn.contains("/") ? roleArn.substring(roleArn.lastIndexOf('/') + 1) : roleArn,
                        "global", account, false, "{}");
                link(id, roleId, "assumes");
                keys++;
            }
            if (!digest.isBlank()) {
                UUID img = upsert(findings, "aws", "container-image", digest, imageUri.isBlank() ? digest : imageUri,
                        region, account, false, "{\"imageDigest\":\"" + digest + "\",\"imageUri\":\"" + imageUri + "\"}");
                link(id, img, "uses-image");
                keys++;
            }
        }
        return keys;
    }

    private int inventoryAwsEks(List<FindingDraft> findings, String region, String profile,
                                String account, UUID accountId) {
        JsonNode eks = awsJson(region, profile, List.of("eks", "list-clusters"));
        if (eks == null) return 0;
        int keys = 0;
        for (JsonNode c : eks.path("clusters")) {
            String name = c.asText();
            JsonNode detail = awsJson(region, profile, List.of("eks", "describe-cluster", "--name", name));
            Map<String, Object> meta = new LinkedHashMap<>();
            if (detail != null) {
                JsonNode cluster = detail.path("cluster");
                meta.put("cluster", cluster);
                meta.put("version", cluster.path("version").asText(""));
                meta.put("endpoint", cluster.path("endpoint").asText(""));
                meta.put("oidcIssuer", cluster.path("identity").path("oidc").path("issuer").asText(""));
                boolean pub = !"false".equalsIgnoreCase(
                        cluster.path("resourcesVpcConfig").path("endpointPublicAccess").asText("true"));
                String metaJson;
                try {
                    metaJson = mapper.writeValueAsString(meta);
                } catch (Exception e) {
                    metaJson = cluster.toString();
                }
                UUID id = upsert(findings, "aws", "eks", name, name, region, account, pub, metaJson);
                link(accountId, id, "contains");
                keys++;
                if (pub) {
                    findings.add(assetFinding("EKS public API endpoint: " + name, Severity.HIGH, name,
                            "Cluster endpointPublicAccess is enabled."));
                    findings.get(findings.size() - 1).setSubCategory("PUBLIC_EKS");
                }
            } else {
                UUID id = upsert(findings, "aws", "eks", name, name, region, account, false, "{}");
                link(accountId, id, "contains");
                keys++;
            }
        }
        return keys;
    }

    private int inventoryAwsEcs(List<FindingDraft> findings, String region, String profile,
                                String account, UUID accountId) {
        JsonNode clusters = awsJson(region, profile, List.of("ecs", "list-clusters"));
        if (clusters == null) return 0;
        int keys = 0;
        int serviceCap = 0;
        for (JsonNode cArn : clusters.path("clusterArns")) {
            String clusterArn = cArn.asText();
            String clusterName = clusterArn.contains("/")
                    ? clusterArn.substring(clusterArn.lastIndexOf('/') + 1) : clusterArn;
            UUID clusterId = upsert(findings, "aws", "ecs-cluster", clusterArn, clusterName,
                    region, account, false, "{}");
            link(accountId, clusterId, "contains");
            keys++;
            JsonNode svcs = awsJson(region, profile,
                    List.of("ecs", "list-services", "--cluster", clusterArn, "--max-items", "40"));
            if (svcs == null) continue;
            List<String> serviceArns = new ArrayList<>();
            for (JsonNode s : svcs.path("serviceArns")) {
                serviceArns.add(s.asText());
                if (serviceArns.size() >= 20) break;
            }
            if (serviceArns.isEmpty()) continue;
            // describe-services accepts up to 10
            for (int i = 0; i < serviceArns.size(); i += 10) {
                List<String> batch = serviceArns.subList(i, Math.min(i + 10, serviceArns.size()));
                List<String> cmd = new ArrayList<>(List.of("ecs", "describe-services", "--cluster", clusterArn,
                        "--services"));
                cmd.addAll(batch);
                JsonNode desc = awsJson(region, profile, cmd);
                if (desc == null) continue;
                for (JsonNode svc : desc.path("services")) {
                    if (serviceCap++ >= 40) return keys;
                    String svcArn = svc.path("serviceArn").asText();
                    String svcName = svc.path("serviceName").asText(svcArn);
                    String taskDef = svc.path("taskDefinition").asText("");
                    Map<String, Object> meta = new LinkedHashMap<>();
                    meta.put("service", svc);
                    meta.put("taskDefinition", taskDef);
                    List<String> digests = new ArrayList<>();
                    List<String> images = new ArrayList<>();
                    String taskRole = "";
                    if (!taskDef.isBlank()) {
                        JsonNode td = awsJson(region, profile,
                                List.of("ecs", "describe-task-definition", "--task-definition", taskDef));
                        if (td != null) {
                            JsonNode tdef = td.path("taskDefinition");
                            meta.put("taskDefinitionDetail", tdef);
                            taskRole = tdef.path("taskRoleArn").asText("");
                            if (taskRole.isBlank()) taskRole = tdef.path("executionRoleArn").asText("");
                            for (JsonNode container : tdef.path("containerDefinitions")) {
                                String image = container.path("image").asText("");
                                if (image.isBlank()) continue;
                                images.add(image);
                                String digest = extractDigest(image);
                                if (digest.isBlank() && image.contains(".dkr.ecr.") && image.contains(":")) {
                                    digest = resolveEcrDigest(region, profile, image);
                                }
                                if (!digest.isBlank()) digests.add(digest);
                            }
                        }
                    }
                    if (!digests.isEmpty()) meta.put("imageDigests", digests);
                    if (!images.isEmpty()) meta.put("images", images);
                    if (!digests.isEmpty()) meta.put("imageDigest", digests.get(0));
                    String metaJson;
                    try {
                        metaJson = mapper.writeValueAsString(meta);
                    } catch (Exception e) {
                        metaJson = svc.toString();
                    }
                    UUID svcId = upsert(findings, "aws", "ecs-service", svcArn, svcName, region, account, false, metaJson);
                    link(clusterId, svcId, "contains");
                    link(svcId, clusterId, "runs-on");
                    keys++;
                    for (String digest : digests) {
                        UUID img = upsert(findings, "aws", "container-image", digest, digest, region, account, false,
                                "{\"imageDigest\":\"" + digest + "\"}");
                        link(svcId, img, "uses-image");
                        keys++;
                    }
                    if (!taskRole.isBlank()) {
                        UUID roleId = upsert(findings, "aws", "iam-role", taskRole,
                                taskRole.contains("/") ? taskRole.substring(taskRole.lastIndexOf('/') + 1) : taskRole,
                                "global", account, false, "{}");
                        link(svcId, roleId, "assumes");
                        keys++;
                    }
                }
            }
        }
        return keys;
    }

    private String resolveEcrDigest(String region, String profile, String image) {
        try {
            // 123.dkr.ecr.region.amazonaws.com/repo:tag
            int slash = image.indexOf('/');
            if (slash < 0) return "";
            String repoAndTag = image.substring(slash + 1);
            int at = repoAndTag.indexOf('@');
            if (at > 0) return extractDigest(repoAndTag.substring(at));
            int colon = repoAndTag.lastIndexOf(':');
            String repo = colon > 0 ? repoAndTag.substring(0, colon) : repoAndTag;
            String tag = colon > 0 ? repoAndTag.substring(colon + 1) : "latest";
            JsonNode img = awsJson(region, profile, List.of("ecr", "describe-images",
                    "--repository-name", repo, "--image-ids", "imageTag=" + tag));
            if (img == null) return "";
            for (JsonNode d : img.path("imageDetails")) {
                String digest = d.path("imageDigest").asText("");
                if (!digest.isBlank()) return digest.toLowerCase(Locale.ROOT);
            }
        } catch (Exception ignored) {
        }
        return "";
    }

    private static String extractDigest(String image) {
        if (image == null || image.isBlank()) return "";
        int at = image.indexOf("@sha256:");
        if (at >= 0) return image.substring(at + 1).toLowerCase(Locale.ROOT);
        if (image.toLowerCase(Locale.ROOT).startsWith("sha256:")) return image.toLowerCase(Locale.ROOT);
        return "";
    }

    private int inventoryAwsSecretsAndKms(List<FindingDraft> findings, String region, String profile,
                                          String account, UUID accountId) {
        int keys = 0;
        JsonNode secrets = awsJson(region, profile, List.of("secretsmanager", "list-secrets", "--max-results", "40"));
        if (secrets != null) {
            int n = 0;
            for (JsonNode s : secrets.path("SecretList")) {
                if (n++ >= 40) break;
                String name = s.path("Name").asText();
                String arn = s.path("ARN").asText(name);
                Map<String, Object> meta = new LinkedHashMap<>();
                meta.put("secret", s);
                JsonNode pol = awsJson(region, profile,
                        List.of("secretsmanager", "get-resource-policy", "--secret-id", arn));
                if (pol != null) meta.put("ResourcePolicy", pol.path("ResourcePolicy"));
                String metaJson;
                try {
                    metaJson = mapper.writeValueAsString(meta);
                } catch (Exception e) {
                    metaJson = s.toString();
                }
                UUID id = upsert(findings, "aws", "secret", arn, name, region, account, false, metaJson);
                link(accountId, id, "contains");
                keys++;
                String polStr = meta.containsKey("ResourcePolicy")
                        ? String.valueOf(meta.get("ResourcePolicy")).toLowerCase(Locale.ROOT) : "";
                if (polStr.contains("\"aws\":\"*\"") || polStr.contains("\"principal\":\"*\"")) {
                    findings.add(assetFinding("Secret resource policy public: " + name, Severity.CRITICAL, arn,
                            "Secrets Manager resource policy allows wildcard principal."));
                    findings.get(findings.size() - 1).setSubCategory("SECRET_PUBLIC_POLICY");
                }
                // Link IAM roles that mention this secret ARN in expanded policies
                for (CloudAssetEntity role : assetRepository.findAll()) {
                    if (!"aws".equalsIgnoreCase(role.getProvider())) continue;
                    if (!"iam-role".equalsIgnoreCase(role.getAssetType())) continue;
                    String rm = role.getMetadataJson() == null ? "" : role.getMetadataJson();
                    if (rm.contains(arn) || rm.contains(name)
                            || rm.toLowerCase(Locale.ROOT).contains("secretsmanager:getsecretvalue")) {
                        link(role.getId(), id, "can-read-secret");
                    }
                }
            }
        }
        JsonNode keysList = awsJson(region, profile, List.of("kms", "list-keys"));
        if (keysList != null) {
            int n = 0;
            for (JsonNode k : keysList.path("Keys")) {
                if (n++ >= 25) break;
                String keyId = k.path("KeyId").asText();
                JsonNode meta = awsJson(region, profile, List.of("kms", "describe-key", "--key-id", keyId));
                JsonNode pol = awsJson(region, profile, List.of("kms", "get-key-policy",
                        "--key-id", keyId, "--policy-name", "default"));
                Map<String, Object> m = new LinkedHashMap<>();
                if (meta != null) m.put("key", meta.path("KeyMetadata"));
                if (pol != null) m.put("policy", pol.path("Policy"));
                String arn = meta != null ? meta.path("KeyMetadata").path("Arn").asText(keyId) : keyId;
                String name = meta != null ? meta.path("KeyMetadata").path("Description").asText(keyId) : keyId;
                if (name == null || name.isBlank()) name = keyId;
                String metaJson;
                try {
                    metaJson = mapper.writeValueAsString(m);
                } catch (Exception e) {
                    metaJson = "{}";
                }
                UUID id = upsert(findings, "aws", "kms-key", arn, name.length() > 80 ? keyId : name,
                        region, account, false, metaJson);
                link(accountId, id, "contains");
                keys++;
                String polStr = pol == null ? "" : pol.path("Policy").asText("").toLowerCase(Locale.ROOT);
                if (polStr.contains("\"aws\":\"*\"") || polStr.contains("\"principal\":\"*\"")) {
                    findings.add(assetFinding("KMS key policy allows wildcard principal: " + keyId,
                            Severity.CRITICAL, arn, "Key policy grants broad principal access."));
                    findings.get(findings.size() - 1).setSubCategory("KMS_PUBLIC_POLICY");
                }
                for (CloudAssetEntity role : assetRepository.findAll()) {
                    if (!"aws".equalsIgnoreCase(role.getProvider())) continue;
                    if (!"iam-role".equalsIgnoreCase(role.getAssetType())) continue;
                    String rm = role.getMetadataJson() == null ? "" : role.getMetadataJson().toLowerCase(Locale.ROOT);
                    if (rm.contains(keyId.toLowerCase(Locale.ROOT)) || rm.contains("kms:decrypt")
                            || rm.contains("\"action\":\"kms:*\"")) {
                        link(role.getId(), id, "can-decrypt");
                    }
                }
            }
        }
        // SSM parameters (SecureString markers)
        JsonNode params = awsJson(region, profile, List.of("ssm", "describe-parameters", "--max-results", "30"));
        if (params != null) {
            int n = 0;
            for (JsonNode p : params.path("Parameters")) {
                if (n++ >= 30) break;
                String name = p.path("Name").asText();
                String type = p.path("Type").asText("");
                UUID id = upsert(findings, "aws", "ssm-parameter", name, name, region, account, false, p.toString());
                link(accountId, id, "contains");
                keys++;
                if ("SecureString".equalsIgnoreCase(type)) {
                    for (CloudAssetEntity role : assetRepository.findAll()) {
                        if (!"iam-role".equalsIgnoreCase(role.getAssetType())) continue;
                        String rm = role.getMetadataJson() == null ? "" : role.getMetadataJson();
                        if (rm.contains(name) || rm.toLowerCase(Locale.ROOT).contains("ssm:getparameter")) {
                            link(role.getId(), id, "can-read-secret");
                        }
                    }
                }
            }
        }
        return keys;
    }

    private int inventoryAwsVpcTopology(List<FindingDraft> findings, String region, String profile,
                                        String account, UUID accountId) {
        int keys = 0;
        Map<String, UUID> vpcIds = new LinkedHashMap<>();
        for (CloudAssetEntity a : assetRepository.findAll()) {
            if ("aws".equalsIgnoreCase(a.getProvider()) && "vpc".equalsIgnoreCase(a.getAssetType())
                    && a.getExternalId() != null) {
                vpcIds.put(a.getExternalId(), a.getId());
            }
        }
        JsonNode peerings = awsJson(region, profile, List.of("ec2", "describe-vpc-peering-connections"));
        if (peerings != null) {
            for (JsonNode p : peerings.path("VpcPeeringConnections")) {
                String status = p.path("Status").path("Code").asText("");
                if (!"active".equalsIgnoreCase(status) && !"pending-acceptance".equalsIgnoreCase(status)) continue;
                String pcx = p.path("VpcPeeringConnectionId").asText();
                String requester = p.path("RequesterVpcInfo").path("VpcId").asText("");
                String accepter = p.path("AccepterVpcInfo").path("VpcId").asText("");
                UUID edgeAsset = upsert(findings, "aws", "vpc-peering", pcx, pcx, region, account, false, p.toString());
                link(accountId, edgeAsset, "contains");
                keys++;
                UUID from = vpcIds.get(requester);
                UUID to = vpcIds.get(accepter);
                if (from != null && to != null) {
                    link(from, to, "peers");
                    link(to, from, "peers");
                } else if (from != null) {
                    link(from, edgeAsset, "peers");
                } else if (to != null) {
                    link(to, edgeAsset, "peers");
                }
            }
        }
        JsonNode tgw = awsJson(region, profile, List.of("ec2", "describe-transit-gateway-attachments"));
        if (tgw != null) {
            for (JsonNode a : tgw.path("TransitGatewayAttachments")) {
                if (!"available".equalsIgnoreCase(a.path("State").asText(""))) continue;
                String attId = a.path("TransitGatewayAttachmentId").asText();
                String tgwId = a.path("TransitGatewayId").asText();
                String vpcId = a.path("ResourceId").asText("");
                UUID tgwAsset = upsert(findings, "aws", "transit-gateway", tgwId, tgwId, region, account, false, "{}");
                UUID att = upsert(findings, "aws", "tgw-attachment", attId, attId, region, account, false, a.toString());
                link(accountId, tgwAsset, "contains");
                link(tgwAsset, att, "contains");
                keys += 2;
                UUID vpc = vpcIds.get(vpcId);
                if (vpc != null) {
                    link(vpc, tgwAsset, "routes-via");
                    link(tgwAsset, vpc, "routes-via");
                }
            }
        }
        JsonNode endpoints = awsJson(region, profile, List.of("ec2", "describe-vpc-endpoints"));
        if (endpoints != null) {
            int n = 0;
            for (JsonNode ep : endpoints.path("VpcEndpoints")) {
                if (n++ >= 40) break;
                String epId = ep.path("VpcEndpointId").asText();
                String svc = ep.path("ServiceName").asText("");
                String vpcId = ep.path("VpcId").asText("");
                boolean iface = "Interface".equalsIgnoreCase(ep.path("VpcEndpointType").asText(""));
                UUID id = upsert(findings, "aws", "vpc-endpoint", epId, svc.isBlank() ? epId : svc,
                        region, account, false, ep.toString());
                link(accountId, id, "contains");
                keys++;
                UUID vpc = vpcIds.get(vpcId);
                if (vpc != null) {
                    link(vpc, id, iface ? "privatelink-to" : "routes-via");
                }
            }
        }
        return keys;
    }

    private int inventoryAwsS3(List<FindingDraft> findings, String region, String profile,
                               String account, UUID accountId) {
        int keys = 0;
        JsonNode buckets = awsJson(region, profile, List.of("s3api", "list-buckets"));
        if (buckets == null) return 0;
        int n = 0;
        for (JsonNode b : buckets.path("Buckets")) {
            if (n++ >= 80) break;
            String name = b.path("Name").asText();
            boolean pub = false;
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("Name", name);
            meta.put("CreationDate", b.path("CreationDate").asText(null));
            JsonNode acl = awsJson(region, profile, List.of("s3api", "get-bucket-acl", "--bucket", name));
            if (acl != null) {
                meta.put("ACL", acl);
                for (JsonNode g : acl.path("Grants")) {
                    String uri = g.path("Grantee").path("URI").asText("");
                    if (uri.contains("AllUsers") || uri.contains("AuthenticatedUsers")) {
                        pub = true;
                        break;
                    }
                }
            }
            JsonNode pab = awsJson(region, profile, List.of("s3api", "get-public-access-block", "--bucket", name));
            if (pab != null) meta.put("PublicAccessBlockConfiguration", pab.path("PublicAccessBlockConfiguration"));
            JsonNode enc = awsJson(region, profile, List.of("s3api", "get-bucket-encryption", "--bucket", name));
            if (enc != null) {
                meta.put("ServerSideEncryptionConfiguration", enc.path("ServerSideEncryptionConfiguration"));
            } else {
                meta.put("encryption", "disabled");
            }
            JsonNode ver = awsJson(region, profile, List.of("s3api", "get-bucket-versioning", "--bucket", name));
            if (ver != null) meta.put("Versioning", ver);
            JsonNode log = awsJson(region, profile, List.of("s3api", "get-bucket-logging", "--bucket", name));
            if (log != null) meta.put("LoggingEnabled", log.path("LoggingEnabled"));
            String metaJson;
            try {
                metaJson = mapper.writeValueAsString(meta);
            } catch (Exception e) {
                metaJson = b.toString();
            }
            UUID id = upsert(findings, "aws", "s3", "s3://" + name, name, "global", account, pub, metaJson);
            link(accountId, id, "contains");
            keys++;
            if (pub) {
                findings.add(assetFinding("Public S3 bucket: " + name, Severity.CRITICAL, "s3://" + name,
                        "Bucket ACL grants public or authenticated-users access."));
            }
        }
        return keys;
    }

    private int inventoryAwsTyped(List<FindingDraft> findings, String region, String profile,
                                  String account, UUID accountId, String type, List<String> awsSubcmd,
                                  String arrayField, String nameField, String idField,
                                  java.util.function.Predicate<JsonNode> isPublic,
                                  boolean emitPublicFinding, String publicSubCategory) {
        JsonNode root = awsJson(region, profile, awsSubcmd);
        if (root == null) return 0;
        int keys = 0;
        for (JsonNode n : root.path(arrayField)) {
            String name = nameField == null ? n.asText() : n.path(nameField).asText(n.asText(""));
            if (name == null || name.isBlank()) continue;
            String ext = idField != null && !n.path(idField).asText("").isBlank()
                    ? n.path(idField).asText() : name;
            boolean pub = isPublic != null && isPublic.test(n);
            UUID id = upsert(findings, "aws", type, ext, name, region, account, pub, n.toString());
            link(accountId, id, "contains");
            keys++;
            if (pub && emitPublicFinding) {
                FindingDraft f = assetFinding("Public " + type.toUpperCase(Locale.ROOT) + ": " + name,
                        Severity.CRITICAL, ext,
                        type + " resource is internet-reachable / publicly accessible.");
                if (publicSubCategory != null) f.setSubCategory(publicSubCategory);
                findings.add(f);
            }
            // ELB → SG edges when present
            if ("elb".equals(type)) {
                for (JsonNode sg : n.path("SecurityGroups")) {
                    String sgId = sg.asText("");
                    if (sgId.isBlank()) continue;
                    UUID sgUuid = upsert(findings, "aws", "security-group", sgId, sgId, region, account, false, "{}");
                    link(id, sgUuid, "uses-sg");
                    if (pub) link(sgUuid, id, "exposes");
                }
            }
        }
        return keys;
    }

    private int inventoryAwsIamRoles(List<FindingDraft> findings, String region, String profile,
                                     String account, UUID accountId) {
        JsonNode roles = awsJson(region, profile, List.of("iam", "list-roles", "--max-items", "80"));
        if (roles == null) return 0;
        int keys = 0;
        int n = 0;
        for (JsonNode role : roles.path("Roles")) {
            if (n++ >= 60) break;
            String name = role.path("RoleName").asText();
            String arn = role.path("Arn").asText(name);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("RoleName", name);
            meta.put("Arn", arn);
            meta.put("AssumeRolePolicyDocument", role.path("AssumeRolePolicyDocument"));
            meta.put("RoleLastUsed", role.path("RoleLastUsed"));
            JsonNode attached = awsJson(region, profile,
                    List.of("iam", "list-attached-role-policies", "--role-name", name));
            if (attached != null) meta.put("AttachedPolicies", attached.path("AttachedPolicies"));
            JsonNode inline = awsJson(region, profile,
                    List.of("iam", "list-role-policies", "--role-name", name));
            if (inline != null) {
                meta.put("InlinePolicyNames", inline.path("PolicyNames"));
                // sample first inline policy document for CIEM wildcards
                if (inline.path("PolicyNames").isArray() && inline.path("PolicyNames").size() > 0) {
                    String pn = inline.path("PolicyNames").get(0).asText();
                    JsonNode doc = awsJson(region, profile,
                            List.of("iam", "get-role-policy", "--role-name", name, "--policy-name", pn));
                    if (doc != null) meta.put("InlinePolicySample", doc.path("PolicyDocument"));
                }
            }
            // Expand managed policy documents (effective CIEM — not just policy names)
            List<Object> expanded = new ArrayList<>();
            if (attached != null) {
                int polN = 0;
                for (JsonNode p : attached.path("AttachedPolicies")) {
                    String pname = p.path("PolicyName").asText("");
                    String parn = p.path("PolicyArn").asText("");
                    if (pname.toLowerCase(Locale.ROOT).contains("admin")) {
                        meta.put("AdministratorAccess", true);
                    }
                    if (parn.isBlank() || polN >= 3) continue;
                    JsonNode pol = awsJson(region, profile, List.of("iam", "get-policy", "--policy-arn", parn));
                    if (pol == null) continue;
                    String ver = pol.path("Policy").path("DefaultVersionId").asText("");
                    if (ver.isBlank()) continue;
                    JsonNode verDoc = awsJson(region, profile, List.of("iam", "get-policy-version",
                            "--policy-arn", parn, "--version-id", ver));
                    if (verDoc == null) continue;
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("PolicyName", pname);
                    row.put("PolicyArn", parn);
                    row.put("Document", verDoc.path("PolicyVersion").path("Document"));
                    expanded.add(row);
                    polN++;
                    String docStr = verDoc.path("PolicyVersion").path("Document").toString().toLowerCase(Locale.ROOT);
                    if (docStr.contains("\"action\":\"*\"") || docStr.contains("\"*:*\"")) {
                        meta.put("WildcardActions", true);
                    }
                }
            }
            if (!expanded.isEmpty()) meta.put("ExpandedManagedPolicies", expanded);
            String metaJson;
            try {
                metaJson = mapper.writeValueAsString(meta);
            } catch (Exception e) {
                metaJson = role.toString();
            }
            UUID id = upsert(findings, "aws", "iam-role", arn, name, "global", account, false, metaJson);
            link(accountId, id, "contains");
            keys++;
            String trust = role.path("AssumeRolePolicyDocument").toString().toLowerCase(Locale.ROOT);
            if (trust.contains("\"aws\":\"*\"") || trust.contains("\"principal\":\"*\"")) {
                findings.add(assetFinding("IAM role public trust: " + name, Severity.CRITICAL, arn,
                        "AssumeRole trust policy allows wildcard principal."));
            }
            // IRSA: OIDC trust → EKS cluster assumes role
            if (trust.contains("oidc.eks") || trust.contains("oidc-provider/oidc.eks")) {
                for (CloudAssetEntity eks : assetRepository.findAll()) {
                    if (!"aws".equalsIgnoreCase(eks.getProvider())) continue;
                    if (!"eks".equalsIgnoreCase(eks.getAssetType())) continue;
                    String eksMeta = eks.getMetadataJson() == null ? "" : eks.getMetadataJson().toLowerCase(Locale.ROOT);
                    String eksName = eks.getName() == null ? "" : eks.getName().toLowerCase(Locale.ROOT);
                    if (trust.contains(eksName) || (!eksMeta.isBlank() && trust.contains("oidc.eks"))) {
                        link(eks.getId(), id, "assumes");
                        break;
                    }
                }
            }
        }
        return keys;
    }

    private List<FindingDraft> inventoryAzure(String subscription) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!processRunner.commandExists("az")) {
            findings.add(info("Azure CLI missing — inventory skipped", "Install azure-cli"));
            return findings;
        }
        Instant runStart = Instant.now();
        if (subscription != null && !subscription.isBlank()) {
            processRunner.run(List.of("az", "account", "set", "--subscription", subscription), 30);
        }
        String acct = subscription == null || subscription.isBlank() ? "default" : subscription;
        UUID subNode = upsert(findings, "azure", "subscription", acct, acct, "global", subscription, false, "{}");

        Map<String, UUID> vmByResourceId = new LinkedHashMap<>();
        JsonNode vms = azJson(List.of("vm", "list", "-d", "-o", "json"));
        if (vms != null && vms.isArray()) {
            for (JsonNode vm : vms) {
                String id = vm.path("id").asText();
                String name = vm.path("name").asText();
                boolean pub = !vm.path("publicIps").asText("").isBlank();
                UUID assetId = upsert(findings, "azure", "vm", id, name,
                        vm.path("location").asText(""), subscription, pub, vm.toString());
                link(subNode, assetId, "contains");
                vmByResourceId.put(id.toLowerCase(Locale.ROOT), assetId);
                // Managed identity → entra principal assumes
                JsonNode identity = vm.path("identity");
                if (!identity.isMissingNode()) {
                    String principalId = identity.path("principalId").asText("");
                    if (!principalId.isBlank()) {
                        UUID mi = upsert(findings, "azure", "managed-identity", principalId,
                                name + "-identity", vm.path("location").asText(""), subscription, false,
                                identity.toString());
                        link(assetId, mi, "assumes");
                    }
                    JsonNode uai = identity.path("userAssignedIdentities");
                    if (uai.isObject()) {
                        var it = uai.fields();
                        while (it.hasNext()) {
                            var entry = it.next();
                            JsonNode ua = entry.getValue();
                            String uaId = ua.path("principalId").asText(ua.path("clientId").asText(""));
                            if (uaId.isBlank()) continue;
                            UUID mi = upsert(findings, "azure", "managed-identity", uaId,
                                    entry.getKey().contains("/")
                                            ? entry.getKey().substring(entry.getKey().lastIndexOf('/') + 1) : uaId,
                                    vm.path("location").asText(""), subscription, false, ua.toString());
                            link(assetId, mi, "assumes");
                        }
                    }
                }
                if (pub) {
                    findings.add(assetFinding("Public Azure VM: " + name, Severity.HIGH, id,
                            "VM has public IP(s): " + vm.path("publicIps").asText()));
                    findings.get(findings.size() - 1).setSubCategory("PUBLIC_COMPUTE");
                }
            }
        }
        inventoryAzureStorage(findings, subNode, subscription);
        inventoryAzList(findings, subNode, subscription, "aks", List.of("aks", "list", "-o", "json"));
        inventoryAzList(findings, subNode, subscription, "keyvault", List.of("keyvault", "list", "-o", "json"));
        inventoryAzList(findings, subNode, subscription, "sql-server", List.of("sql", "server", "list", "-o", "json"));
        inventoryAzList(findings, subNode, subscription, "webapp", List.of("webapp", "list", "-o", "json"));
        inventoryAzList(findings, subNode, subscription, "functionapp", List.of("functionapp", "list", "-o", "json"));
        inventoryAzureAcr(findings, subNode, subscription);
        inventoryAzureNsgPaths(findings, subNode, subscription, vmByResourceId);

        findings.addAll(detectDrift("azure", subscription, null, runStart));
        findings.add(info("Azure inventory complete",
                "VMs, storage (encryption/HTTPS), AKS, Key Vault, SQL, NSG→port→VM edges, App Service, Functions, ACR digests indexed."));
        return findings;
    }

    private void inventoryAzureAcr(List<FindingDraft> findings, UUID subNode, String subscription) {
        JsonNode registries = azJson(List.of("acr", "list", "-o", "json"));
        if (registries == null || !registries.isArray()) return;
        for (JsonNode reg : registries) {
            String login = reg.path("loginServer").asText(reg.path("name").asText(""));
            String name = reg.path("name").asText(login);
            String id = reg.path("id").asText(login);
            String loc = reg.path("location").asText("");
            UUID regId = upsert(findings, "azure", "container-registry", id, name, loc, subscription, false, reg.toString());
            link(subNode, regId, "contains");
            JsonNode repos = azJson(List.of("acr", "repository", "list", "--name", name, "-o", "json"));
            if (repos == null || !repos.isArray()) continue;
            int rN = 0;
            for (JsonNode r : repos) {
                if (rN++ >= 20) break;
                String repo = r.isTextual() ? r.asText() : r.path("name").asText("");
                if (repo.isBlank()) continue;
                JsonNode manifests = azJson(List.of("acr", "manifest", "list-metadata",
                        "--name", name, "--repository", repo, "-o", "json"));
                if (manifests == null || !manifests.isArray()) continue;
                int mN = 0;
                for (JsonNode man : manifests) {
                    if (mN++ >= 10) break;
                    String digest = man.path("digest").asText("").toLowerCase(Locale.ROOT);
                    if (digest.isBlank()) digest = man.path("Digest").asText("").toLowerCase(Locale.ROOT);
                    if (digest.isBlank()) continue;
                    List<String> tags = new ArrayList<>();
                    for (JsonNode t : man.path("tags")) tags.add(t.asText());
                    Map<String, Object> im = new LinkedHashMap<>();
                    im.put("imageDigest", digest);
                    im.put("repository", repo);
                    im.put("loginServer", login);
                    im.put("tags", tags);
                    String display = login + "/" + repo + (tags.isEmpty() ? "@" + digest : ":" + tags.get(0));
                    String imgMeta;
                    try {
                        imgMeta = mapper.writeValueAsString(im);
                    } catch (Exception e) {
                        imgMeta = "{\"imageDigest\":\"" + digest + "\"}";
                    }
                    UUID imgId = upsert(findings, "azure", "container-image", digest, display, loc, subscription, false, imgMeta);
                    link(regId, imgId, "contains-image");
                }
            }
        }
    }

    private void inventoryAzureStorage(List<FindingDraft> findings, UUID subNode, String subscription) {
        JsonNode storage = azJson(List.of("storage", "account", "list", "-o", "json"));
        if (storage == null || !storage.isArray()) return;
        for (JsonNode s : storage) {
            boolean pub = s.path("allowBlobPublicAccess").asBoolean(false);
            boolean httpsOnly = s.path("enableHttpsTrafficOnly").asBoolean(true);
            boolean blobEnc = s.path("encryption").path("services").path("blob").path("enabled").asBoolean(true);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("allowBlobPublicAccess", pub);
            meta.put("enableHttpsTrafficOnly", httpsOnly);
            meta.put("blobEncryption", blobEnc);
            meta.put("minimumTlsVersion", s.path("minimumTlsVersion").asText(""));
            meta.put("raw", s);
            String metaJson;
            try {
                metaJson = mapper.writeValueAsString(meta);
            } catch (Exception e) {
                metaJson = s.toString();
            }
            UUID assetId = upsert(findings, "azure", "storage", s.path("id").asText(), s.path("name").asText(),
                    s.path("location").asText(""), subscription, pub, metaJson);
            link(subNode, assetId, "contains");
            if (pub) {
                findings.add(assetFinding("Public Azure storage: " + s.path("name").asText(),
                        Severity.CRITICAL, s.path("id").asText(), "allowBlobPublicAccess=true"));
                findings.get(findings.size() - 1).setSubCategory("PUBLIC_STORAGE");
            }
            if (!httpsOnly) {
                findings.add(assetFinding("Azure storage HTTPS not enforced: " + s.path("name").asText(),
                        Severity.HIGH, s.path("id").asText(), "enableHttpsTrafficOnly=false"));
                findings.get(findings.size() - 1).setSubCategory("STORAGE_TLS");
            }
            if (!blobEnc) {
                findings.add(assetFinding("Azure storage blob encryption disabled: " + s.path("name").asText(),
                        Severity.HIGH, s.path("id").asText(), "encryption.services.blob.enabled=false"));
                findings.get(findings.size() - 1).setSubCategory("STORAGE_ENCRYPTION");
            }
        }
    }

    private void inventoryAzureNsgPaths(List<FindingDraft> findings, UUID subNode, String subscription,
                                        Map<String, UUID> vmByResourceId) {
        Map<String, UUID> nsgIds = new LinkedHashMap<>();
        Map<String, List<String>> nsgOpenPorts = new LinkedHashMap<>();
        JsonNode nsgs = azJson(List.of("network", "nsg", "list", "-o", "json"));
        if (nsgs != null && nsgs.isArray()) {
            for (JsonNode nsg : nsgs) {
                String nsgId = nsg.path("id").asText();
                String name = nsg.path("name").asText(nsgId);
                UUID assetId = upsert(findings, "azure", "nsg", nsgId, name,
                        nsg.path("location").asText(""), subscription, false, nsg.toString());
                link(subNode, assetId, "contains");
                nsgIds.put(nsgId.toLowerCase(Locale.ROOT), assetId);
                List<String> openPorts = new ArrayList<>();
                for (JsonNode rule : nsg.path("securityRules")) {
                    if (!"Allow".equalsIgnoreCase(rule.path("access").asText())) continue;
                    if (!isAzureInternetSource(rule)) continue;
                    String direction = rule.path("direction").asText("Inbound");
                    if (!"Inbound".equalsIgnoreCase(direction)) continue;
                    String proto = rule.path("protocol").asText("Tcp");
                    if ("*".equals(proto)) proto = "all";
                    String ports = rule.path("destinationPortRange").asText(
                            rule.path("destinationPortRanges").isArray() && rule.path("destinationPortRanges").size() > 0
                                    ? rule.path("destinationPortRanges").get(0).asText("*") : "*");
                    String portRel = "opens:" + proto.toLowerCase(Locale.ROOT) + "/" + ports;
                    openPorts.add(portRel);
                    findings.add(assetFinding("NSG open from Internet: " + name, Severity.CRITICAL, nsgId,
                            "Rule " + rule.path("name").asText() + " allows Internet on " + portRel));
                    findings.get(findings.size() - 1).setSubCategory("OPEN_NSG");
                }
                if (!openPorts.isEmpty()) nsgOpenPorts.put(nsgId.toLowerCase(Locale.ROOT), openPorts);
            }
        }
        // NIC → NSG membership → VM opens:port edges
        JsonNode nics = azJson(List.of("network", "nic", "list", "-o", "json"));
        if (nics == null || !nics.isArray()) return;
        for (JsonNode nic : nics) {
            String nsgRef = nic.path("networkSecurityGroup").path("id").asText("");
            String vmRef = nic.path("virtualMachine").path("id").asText("");
            if (nsgRef.isBlank() || vmRef.isBlank()) continue;
            UUID nsgUuid = nsgIds.get(nsgRef.toLowerCase(Locale.ROOT));
            UUID vmUuid = vmByResourceId.get(vmRef.toLowerCase(Locale.ROOT));
            if (nsgUuid == null || vmUuid == null) continue;
            List<String> ports = nsgOpenPorts.getOrDefault(nsgRef.toLowerCase(Locale.ROOT), List.of());
            for (String portRel : ports) {
                link(nsgUuid, vmUuid, portRel);
                link(nsgUuid, vmUuid, "exposed-by-sg");
            }
        }
    }

    private static boolean isAzureInternetSource(JsonNode rule) {
        if (isInternetPrefix(rule.path("sourceAddressPrefix").asText(""))) return true;
        for (JsonNode p : rule.path("sourceAddressPrefixes")) {
            if (isInternetPrefix(p.asText(""))) return true;
        }
        return false;
    }

    private static boolean isInternetPrefix(String p) {
        if (p == null || p.isBlank()) return false;
        return "*".equals(p) || "Internet".equalsIgnoreCase(p) || "0.0.0.0/0".equals(p) || "::/0".equals(p);
    }

    private void inventoryAzList(List<FindingDraft> findings, UUID subNode, String subscription,
                                 String type, List<String> cmd) {
        JsonNode arr = azJson(cmd);
        if (arr == null || !arr.isArray()) return;
        for (JsonNode n : arr) {
            String id = n.path("id").asText(n.path("name").asText());
            String name = n.path("name").asText(id);
            UUID assetId = upsert(findings, "azure", type, id, name,
                    n.path("location").asText(""), subscription, false, n.toString());
            link(subNode, assetId, "contains");
        }
    }

    private List<FindingDraft> inventoryGcp(String project) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!processRunner.commandExists("gcloud")) {
            findings.add(info("gcloud missing — inventory skipped", "Install Google Cloud SDK"));
            return findings;
        }
        Instant runStart = Instant.now();
        String proj = project == null || project.isBlank() ? "" : project;
        UUID projId = upsert(findings, "gcp", "project", proj.isBlank() ? "default" : proj,
                proj.isBlank() ? "default" : proj, "global", proj, false, "{}");

        Map<String, UUID> gceByName = new LinkedHashMap<>();
        Map<String, List<String>> gceTags = new LinkedHashMap<>();
        List<String> instCmd = gcloudBase(proj, "compute", "instances", "list");
        JsonNode instances = gcloudJson(instCmd);
        if (instances != null && instances.isArray()) {
            for (JsonNode i : instances) {
                String name = i.path("name").asText();
                boolean pub = i.path("networkInterfaces").isArray()
                        && i.path("networkInterfaces").size() > 0
                        && i.path("networkInterfaces").get(0).path("accessConfigs").isArray()
                        && i.path("networkInterfaces").get(0).path("accessConfigs").size() > 0;
                UUID id = upsert(findings, "gcp", "gce", i.path("selfLink").asText(name), name,
                        i.path("zone").asText(""), proj, pub, i.toString());
                link(projId, id, "contains");
                gceByName.put(name.toLowerCase(Locale.ROOT), id);
                List<String> tags = new ArrayList<>();
                for (JsonNode t : i.path("tags").path("items")) tags.add(t.asText());
                gceTags.put(name.toLowerCase(Locale.ROOT), tags);
                String saEmail = i.path("serviceAccounts").isArray() && i.path("serviceAccounts").size() > 0
                        ? i.path("serviceAccounts").get(0).path("email").asText("") : "";
                if (!saEmail.isBlank()) {
                    UUID sa = upsert(findings, "gcp", "service-account", "serviceAccount:" + saEmail, saEmail,
                            "global", proj, false, "{\"email\":\"" + saEmail + "\"}");
                    link(id, sa, "assumes");
                }
                if (pub) {
                    findings.add(assetFinding("Public GCE instance: " + name, Severity.HIGH, name,
                            "Instance has external accessConfig."));
                    findings.get(findings.size() - 1).setSubCategory("PUBLIC_COMPUTE");
                }
            }
        }
        inventoryGcpBuckets(findings, proj, projId);
        inventoryGcpList(findings, proj, projId, "gke", gcloudBase(proj, "container", "clusters", "list"), "name", "");
        inventoryGcpList(findings, proj, projId, "cloudsql", gcloudBase(proj, "sql", "instances", "list"), "name", "");
        inventoryGcpList(findings, proj, projId, "run",
                gcloudBase(proj, "run", "services", "list", "--platform=managed"), "metadata.name", "");
        inventoryGcpList(findings, proj, projId, "functions", gcloudBase(proj, "functions", "list", "--gen2"), "name", "");
        inventoryGcpArtifactImages(findings, proj, projId);
        inventoryGcpFirewallPaths(findings, proj, projId, gceByName, gceTags);

        findings.addAll(detectDrift("gcp", proj.isBlank() ? null : proj, null, runStart));
        findings.add(info("GCP inventory complete",
                "GCE, GCS IAM, GKE, Cloud SQL, Cloud Run, Functions, Artifact Registry digests, firewall→port→GCE edges indexed."));
        return findings;
    }

    private void inventoryGcpArtifactImages(List<FindingDraft> findings, String proj, UUID projId) {
        JsonNode repos = gcloudJson(gcloudBase(proj, "artifacts", "repositories", "list"));
        if (repos == null || !repos.isArray()) return;
        for (JsonNode repo : repos) {
            String fullName = repo.path("name").asText("");
            String format = repo.path("format").asText("");
            if (!format.isBlank() && !format.toUpperCase(Locale.ROOT).contains("DOCKER")) continue;
            String[] parts = fullName.split("/");
            if (parts.length < 6) continue;
            String loc = parts[3];
            String repoName = parts[5];
            String project = parts[1];
            UUID regId = upsert(findings, "gcp", "container-registry", fullName, repoName, loc, project, false, repo.toString());
            link(projId, regId, "contains");
            List<String> imgCmd = gcloudBase(project, "artifacts", "docker", "images", "list",
                    loc + "-docker.pkg.dev/" + project + "/" + repoName,
                    "--include-tags", "--limit=30");
            JsonNode images = gcloudJson(imgCmd);
            if (images == null || !images.isArray()) continue;
            int n = 0;
            for (JsonNode img : images) {
                if (n++ >= 20) break;
                String digest = img.path("version").asText("").toLowerCase(Locale.ROOT);
                if (!digest.startsWith("sha256:")) {
                    Matcher dm = Pattern.compile("(?i)(sha256:[a-f0-9]{12,64})").matcher(img.toString());
                    digest = dm.find() ? dm.group(1).toLowerCase(Locale.ROOT) : "";
                }
                if (digest.isBlank()) continue;
                List<String> tags = new ArrayList<>();
                for (JsonNode t : img.path("tags")) tags.add(t.asText());
                Map<String, Object> im = new LinkedHashMap<>();
                im.put("imageDigest", digest);
                im.put("repository", repoName);
                im.put("package", img.path("package").asText(""));
                im.put("tags", tags);
                String display = img.path("package").asText(digest);
                String imgMeta;
                try {
                    imgMeta = mapper.writeValueAsString(im);
                } catch (Exception e) {
                    imgMeta = "{\"imageDigest\":\"" + digest + "\"}";
                }
                UUID imgId = upsert(findings, "gcp", "container-image", digest, display, loc, project, false, imgMeta);
                link(regId, imgId, "contains-image");
            }
        }
    }

    private void inventoryGcpBuckets(List<FindingDraft> findings, String proj, UUID projId) {
        JsonNode arr = gcloudJson(gcloudBase(proj, "storage", "buckets", "list"));
        if (arr == null || !arr.isArray()) return;
        int checked = 0;
        for (JsonNode n : arr) {
            String name = n.path("name").asText();
            if (name == null || name.isBlank()) continue;
            String ext = "gs://" + name;
            boolean pub = false;
            String metaJson = n.toString();
            if (checked < 30) {
                List<String> iamCmd = gcloudBase(proj, "storage", "buckets", "get-iam-policy", "gs://" + name);
                JsonNode iam = gcloudJson(iamCmd);
                checked++;
                if (iam != null) {
                    for (JsonNode b : iam.path("bindings")) {
                        for (JsonNode m : b.path("members")) {
                            String mem = m.asText("");
                            if (mem.startsWith("allUsers") || mem.startsWith("allAuthenticatedUsers")) {
                                pub = true;
                                break;
                            }
                        }
                        if (pub) break;
                    }
                    try {
                        Map<String, Object> meta = new LinkedHashMap<>();
                        meta.put("bucket", n);
                        meta.put("iam", iam);
                        meta.put("publicIam", pub);
                        metaJson = mapper.writeValueAsString(meta);
                    } catch (Exception ignored) {
                        metaJson = n.toString();
                    }
                }
            }
            UUID id = upsert(findings, "gcp", "gcs", ext, name, "global", proj, pub, metaJson);
            link(projId, id, "contains");
            if (pub) {
                findings.add(assetFinding("Public GCS bucket IAM: " + name, Severity.CRITICAL, ext,
                        "Bucket IAM grants allUsers or allAuthenticatedUsers."));
                findings.get(findings.size() - 1).setSubCategory("PUBLIC_STORAGE");
            }
        }
    }

    private void inventoryGcpFirewallPaths(List<FindingDraft> findings, String proj, UUID projId,
                                           Map<String, UUID> gceByName, Map<String, List<String>> gceTags) {
        JsonNode firewalls = gcloudJson(gcloudBase(proj, "compute", "firewall-rules", "list"));
        if (firewalls == null || !firewalls.isArray()) return;
        for (JsonNode fw : firewalls) {
            String name = fw.path("name").asText();
            UUID fwId = upsert(findings, "gcp", "firewall", name, name, "global", proj, false, fw.toString());
            link(projId, fwId, "contains");
            boolean open = false;
            for (JsonNode src : fw.path("sourceRanges")) {
                if ("0.0.0.0/0".equals(src.asText()) || "::/0".equals(src.asText())) {
                    open = true;
                    break;
                }
            }
            if (!open || !"INGRESS".equalsIgnoreCase(fw.path("direction").asText("INGRESS"))) continue;
            List<String> openPorts = new ArrayList<>();
            for (JsonNode allowed : fw.path("allowed")) {
                String proto = allowed.path("IPProtocol").asText("tcp");
                if ("all".equalsIgnoreCase(proto)) {
                    openPorts.add("opens:all/all");
                    continue;
                }
                JsonNode ports = allowed.path("ports");
                if (!ports.isArray() || ports.isEmpty()) {
                    openPorts.add("opens:" + proto + "/all");
                } else {
                    for (JsonNode p : ports) {
                        openPorts.add("opens:" + proto + "/" + p.asText());
                    }
                }
            }
            findings.add(assetFinding("GCP firewall open to world: " + name, Severity.CRITICAL, name,
                    "sourceRanges includes 0.0.0.0/0 on " + String.join(", ", openPorts)));
            findings.get(findings.size() - 1).setSubCategory("OPEN_FW");

            List<String> targetTags = new ArrayList<>();
            for (JsonNode t : fw.path("targetTags")) targetTags.add(t.asText());
            for (Map.Entry<String, UUID> e : gceByName.entrySet()) {
                List<String> tags = gceTags.getOrDefault(e.getKey(), List.of());
                boolean applies = targetTags.isEmpty();
                if (!applies) {
                    for (String tt : targetTags) {
                        if (tags.contains(tt)) {
                            applies = true;
                            break;
                        }
                    }
                }
                if (!applies) continue;
                for (String portRel : openPorts) {
                    link(fwId, e.getValue(), portRel);
                    link(fwId, e.getValue(), "exposed-by-sg");
                }
            }
        }
    }

    private void inventoryGcpList(List<FindingDraft> findings, String proj, UUID projId, String type,
                                  List<String> cmd, String namePath, String idPrefix) {
        JsonNode arr = gcloudJson(cmd);
        if (arr == null || !arr.isArray()) return;
        for (JsonNode n : arr) {
            String name = namePath.contains(".")
                    ? n.path("metadata").path("name").asText(n.path("name").asText())
                    : n.path("name").asText();
            if (name == null || name.isBlank()) continue;
            String ext = idPrefix + name;
            UUID id = upsert(findings, "gcp", type, ext, name, "global", proj, false, n.toString());
            link(projId, id, "contains");
        }
    }

    private List<String> gcloudBase(String proj, String... parts) {
        List<String> cmd = new ArrayList<>();
        cmd.add("gcloud");
        cmd.addAll(List.of(parts));
        cmd.add("--format=json");
        if (proj != null && !proj.isBlank()) {
            cmd.add("--project");
            cmd.add(proj);
        }
        return cmd;
    }

    /** Package-visible for tenant isolation tests. */
    UUID upsertAsset(UUID tenantId, String provider, String type, String externalId, String name) {
        INVENTORY_TENANT.set(TenantScope.normalize(tenantId));
        try {
            return upsertInternal(null, provider, type, externalId, name, null, null, false, "{}");
        } finally {
            INVENTORY_TENANT.remove();
        }
    }

    /**
     * Offline / demo inventory ingest (EDR-ingest parity). Upserts assets by externalId, then edges.
     * Body: { assets:[{provider,type,externalId,name,region,accountId,public,tags,metadata}], edges:[{from,to,relation}], enrich? }
     */
    @Transactional
    public Map<String, Object> ingest(Map<String, Object> body, UUID tenantId) {
        if (body == null) throw new IllegalArgumentException("body required");
        INVENTORY_TENANT.set(TenantScope.normalize(tenantId));
        try {
            Map<String, UUID> byExternal = new LinkedHashMap<>();
            int assetsUpserted = 0;
            Object rawAssets = body.get("assets");
            if (rawAssets instanceof List<?> list) {
                for (Object item : list) {
                    if (!(item instanceof Map<?, ?> m)) continue;
                    String provider = str(m.get("provider"), "aws");
                    String type = str(m.get("type"), "unknown");
                    String externalId = str(m.get("externalId"), str(m.get("id"), ""));
                    if (externalId.isBlank()) continue;
                    String name = str(m.get("name"), externalId);
                    String region = str(m.get("region"), null);
                    String account = str(m.get("accountId"), str(m.get("account"), null));
                    boolean pub = bool(m.get("public"));
                    String meta = metaJson(m.get("metadata"));
                    UUID id = upsertInternal(null, provider, type, externalId, name, region, account, pub, meta);
                    Object tags = m.get("tags");
                    if (tags != null) {
                        applyTags(id, tags);
                    }
                    byExternal.put(externalId, id);
                    byExternal.put(provider + ":" + externalId, id);
                    assetsUpserted++;
                }
            }
            int edgesLinked = 0;
            Object rawEdges = body.get("edges");
            if (rawEdges instanceof List<?> list) {
                for (Object item : list) {
                    if (!(item instanceof Map<?, ?> m)) continue;
                    UUID from = resolveRef(str(m.get("from"), ""), byExternal, TenantScope.normalize(tenantId));
                    UUID to = resolveRef(str(m.get("to"), ""), byExternal, TenantScope.normalize(tenantId));
                    String rel = str(m.get("relation"), "related");
                    if (from == null || to == null) continue;
                    boolean existed = edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, rel);
                    link(from, to, rel);
                    if (!existed) edgesLinked++;
                }
            }
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("assetsUpserted", assetsUpserted);
            out.put("edgesAdded", edgesLinked);
            out.put("tenantId", TenantScope.normalize(tenantId).toString());
            out.put("cue", "offline inventory for Wiz-style graph demos without live cloud CLIs");
            return out;
        } finally {
            INVENTORY_TENANT.remove();
        }
    }

    @Transactional
    public Map<String, Object> setOwners(UUID assetId, List<String> owners, UUID tenantId) {
        CloudAssetEntity e = assetRepository.findById(assetId)
                .orElseThrow(() -> new IllegalArgumentException("Asset not found"));
        UUID scope = TenantScope.normalize(tenantId);
        if (tenantId != null && e.getTenantId() != null && !scope.equals(e.getTenantId())
                && !TenantScope.UNSCOPED.equals(e.getTenantId())) {
            throw new IllegalArgumentException("Asset not in tenant scope");
        }
        LinkedHashSet<String> cleaned = new LinkedHashSet<>();
        if (owners != null) {
            for (String o : owners) {
                if (o != null && !o.isBlank()) cleaned.add(o.trim());
            }
        }
        String joined = String.join(", ", cleaned);
        String tags = e.getTagsJson() == null || e.getTagsJson().isBlank() ? "{}" : e.getTagsJson().trim();
        try {
            @SuppressWarnings("unchecked")
            Map<String, Object> map = tags.startsWith("{")
                    ? mapper.readValue(tags, Map.class)
                    : new LinkedHashMap<>();
            if (!cleaned.isEmpty()) {
                map.put("owner", cleaned.iterator().next());
                map.put("owners", joined);
            } else {
                map.remove("owner");
                map.remove("owners");
            }
            e.setTagsJson(mapper.writeValueAsString(map));
        } catch (Exception ex) {
            e.setTagsJson("{\"owner\":\"" + joined.replace("\"", "") + "\",\"owners\":\""
                    + joined.replace("\"", "") + "\"}");
        }
        assetRepository.save(e);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("assetId", e.getId().toString());
        out.put("owners", List.copyOf(cleaned));
        out.put("assignee", cleaned.isEmpty() ? null : cleaned.iterator().next());
        out.put("tagsJson", e.getTagsJson());
        return out;
    }

    private void applyTags(UUID assetId, Object tags) {
        assetRepository.findById(assetId).ifPresent(e -> {
            try {
                if (tags instanceof Map<?, ?> m) {
                    e.setTagsJson(mapper.writeValueAsString(m));
                } else if (tags instanceof String s && !s.isBlank()) {
                    e.setTagsJson(s.length() > 4000 ? s.substring(0, 4000) : s);
                }
                assetRepository.save(e);
            } catch (Exception ignored) {
            }
        });
    }

    private UUID resolveRef(String ref, Map<String, UUID> byExternal, UUID tenantId) {
        if (ref == null || ref.isBlank()) return null;
        if (byExternal.containsKey(ref)) return byExternal.get(ref);
        try {
            return UUID.fromString(ref);
        } catch (IllegalArgumentException ignored) {
        }
        return assetRepository.findByTenantIdAndProviderAndExternalId(tenantId, "aws", ref)
                .map(CloudAssetEntity::getId)
                .or(() -> assetRepository.findAll().stream()
                        .filter(a -> ref.equals(a.getExternalId()) || ref.equals(a.getName()))
                        .filter(a -> tenantId == null || TenantScope.UNSCOPED.equals(tenantId)
                                || tenantId.equals(a.getTenantId()) || a.getTenantId() == null)
                        .map(CloudAssetEntity::getId)
                        .findFirst())
                .orElse(null);
    }

    private static String str(Object o, String def) {
        if (o == null) return def;
        String s = o.toString().trim();
        return s.isEmpty() ? def : s;
    }

    private static boolean bool(Object o) {
        if (o instanceof Boolean b) return b;
        if (o == null) return false;
        return "true".equalsIgnoreCase(o.toString()) || "1".equals(o.toString());
    }

    private String metaJson(Object meta) {
        if (meta == null) return "{}";
        try {
            if (meta instanceof String s) return s.isBlank() ? "{}" : s;
            return mapper.writeValueAsString(meta);
        } catch (Exception e) {
            return "{}";
        }
    }

    private UUID upsert(List<FindingDraft> findings, String provider, String type, String externalId,
                        String name, String region, String account, boolean pub, String meta) {
        return upsertInternal(findings, provider, type, externalId, name, region, account, pub, meta);
    }

    private UUID upsert(String provider, String type, String externalId, String name,
                        String region, String account, boolean pub, String meta) {
        return upsertInternal(null, provider, type, externalId, name, region, account, pub, meta);
    }

    private UUID upsertInternal(List<FindingDraft> findings, String provider, String type, String externalId,
                                String name, String region, String account, boolean pub, String meta) {
        UUID tenantId = TenantScope.normalize(INVENTORY_TENANT.get());
        CloudAssetEntity e = assetRepository.findByTenantIdAndProviderAndExternalId(tenantId, provider, externalId)
                .orElseGet(CloudAssetEntity::new);
        boolean existed = e.getId() != null;
        boolean wasPublic = e.isPublicExposure();
        String prevMeta = e.getMetadataJson();
        if (e.getId() == null) e.setId(UUID.randomUUID());
        e.setTenantId(tenantId);
        e.setProvider(provider);
        e.setAssetType(type);
        e.setExternalId(externalId);
        e.setName(name);
        e.setRegion(region);
        e.setAccountId(account);
        e.setPublicExposure(pub);
        String clipped = meta == null ? "{}" : meta.substring(0, Math.min(meta.length(), 8000));
        e.setMetadataJson(clipped);
        e.setLastSeenAt(Instant.now());
        UUID id = assetRepository.save(e).getId();
        if (findings != null && existed) {
            if (wasPublic != pub) {
                findings.add(assetFinding("Inventory drift — exposure changed: " + name,
                        pub ? Severity.CRITICAL : Severity.MEDIUM, externalId,
                        "publicExposure " + wasPublic + " → " + pub));
                findings.get(findings.size() - 1).setSubCategory("INVENTORY_CHANGED");
            } else if (prevMeta != null && !metaFingerprint(prevMeta).equals(metaFingerprint(clipped))) {
                findings.add(new FindingDraft()
                        .setTitle("Inventory drift — metadata changed: " + name)
                        .setDescription("Asset configuration fingerprint changed since last sync.")
                        .setSeverity(Severity.LOW)
                        .setCategory(FindingCategory.MISCONFIG)
                        .setSubCategory("INVENTORY_CHANGED")
                        .setLocation(externalId)
                        .setRemediation("Review cloud change history for unexpected configuration drift.")
                        .setEngineUsed("cloud-inventory@0.3")
                        .setRawTool("cloud-inventory")
                        .setFingerprint("inv|drift|" + provider + "|" + externalId + "|" + metaFingerprint(clipped)));
            }
        }
        return id;
    }

    private List<FindingDraft> detectDrift(String provider, String account, String region, Instant runStart) {
        List<FindingDraft> out = new ArrayList<>();
        for (CloudAssetEntity a : assetRepository.findAll()) {
            if (!provider.equalsIgnoreCase(a.getProvider())) continue;
            if (account != null && a.getAccountId() != null && !account.equals(a.getAccountId())) continue;
            String ar = a.getRegion() == null ? "" : a.getRegion();
            if (!ar.isBlank() && !"global".equalsIgnoreCase(ar) && region != null
                    && !ar.equalsIgnoreCase(region)) {
                continue; // other-region assets not in this sync scope
            }
            if (a.getLastSeenAt() == null || a.getLastSeenAt().isBefore(runStart.minusSeconds(5))) {
                // not refreshed this run → stale / possibly removed
                out.add(new FindingDraft()
                        .setTitle("Inventory drift — asset not seen this sync: " + a.getName())
                        .setDescription("Asset " + a.getAssetType() + " " + a.getExternalId()
                                + " was not refreshed; may have been deleted or moved out of scope.")
                        .setSeverity(Severity.MEDIUM)
                        .setCategory(FindingCategory.MISCONFIG)
                        .setSubCategory("INVENTORY_REMOVED")
                        .setLocation(a.getExternalId())
                        .setComplianceTags("CNAPP|INVENTORY|DRIFT")
                        .setRemediation("Confirm deletion in cloud console; remove stale graph edges if gone.")
                        .setEngineUsed("cloud-inventory@0.3")
                        .setRawTool("cloud-inventory")
                        .setFingerprint("inv|stale|" + provider + "|" + a.getExternalId()));
                if (out.size() >= 40) break;
            }
        }
        return out;
    }

    private static String metaFingerprint(String meta) {
        if (meta == null) return "0";
        // ignore volatile timestamps in fingerprint
        String n = meta.replaceAll("\"LastSeenAt\"\\s*:\\s*\"[^\"]*\"", "")
                .replaceAll("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}", "");
        return Integer.toHexString(n.hashCode());
    }

    private void link(UUID from, UUID to, String relation) {
        if (from == null || to == null) return;
        // Allow opens:* self-loops (host exposes a port on itself); skip other self-edges.
        String rel = relation == null ? "" : relation;
        if (from.equals(to) && !rel.toLowerCase(Locale.ROOT).startsWith("opens:")) return;
        if (edgeRepository.existsByFromAssetIdAndToAssetIdAndRelation(from, to, rel)) return;
        CloudAssetEdgeEntity edge = new CloudAssetEdgeEntity();
        edge.setId(UUID.randomUUID());
        edge.setFromAssetId(from);
        edge.setToAssetId(to);
        edge.setRelation(rel.isBlank() ? "related" : rel);
        edgeRepository.save(edge);
    }

    private JsonNode awsJson(String region, String profile, List<String> sub) {
        List<String> cmd = new ArrayList<>();
        cmd.add("aws");
        cmd.addAll(sub);
        cmd.add("--region");
        cmd.add(region);
        cmd.add("--output");
        cmd.add("json");
        if (profile != null && !profile.isBlank()) {
            cmd.add("--profile");
            cmd.add(profile);
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success()) {
            log.debug("aws inventory fail {}: {}", sub, out.stderr());
            return null;
        }
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private JsonNode azJson(List<String> parts) {
        List<String> cmd = new ArrayList<>();
        cmd.add("az");
        cmd.addAll(parts);
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success()) return null;
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private JsonNode gcloudJson(List<String> cmd) {
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 90);
        if (!out.success()) return null;
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private Map<String, Object> assetView(CloudAssetEntity a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", a.getId().toString());
        m.put("provider", a.getProvider());
        m.put("type", a.getAssetType());
        m.put("assetType", a.getAssetType());
        m.put("externalId", a.getExternalId());
        m.put("name", a.getName());
        m.put("region", a.getRegion());
        m.put("public", a.isPublicExposure());
        m.put("publicExposure", a.isPublicExposure());
        m.put("accountId", a.getAccountId());
        m.put("lastSeenAt", a.getLastSeenAt() == null ? null : a.getLastSeenAt().toString());
        return m;
    }

    private FindingDraft assetFinding(String title, Severity sev, String loc, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory("CLOUD_ASSET")
                .setExposure(Exposure.PUBLIC)
                .setLocation(loc)
                .setRemediation("Review asset exposure in the inventory graph; restrict public access.")
                .setEngineUsed("cloud-inventory@0.2")
                .setRawTool("cloud-inventory")
                .setFingerprint("inv|" + title + "|" + loc);
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setEngineUsed("cloud-inventory@0.2")
                .setRawTool("cloud-inventory")
                .setFingerprint("inv|info|" + title);
    }
}
