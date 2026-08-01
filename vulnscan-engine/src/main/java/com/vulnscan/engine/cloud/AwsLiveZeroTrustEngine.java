package com.vulnscan.engine.cloud;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.external.ProcessRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Live AWS Zero Trust checks via AWS CLI (read-only APIs).
 * Requires caller-provided credentials in the environment / profile — VulnScan never stores them.
 */
@Component
public class AwsLiveZeroTrustEngine {

    private static final Logger log = LoggerFactory.getLogger(AwsLiveZeroTrustEngine.class);
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public AwsLiveZeroTrustEngine(ProcessRunner processRunner) {
        this.processRunner = processRunner;
    }

    public boolean available() {
        return processRunner.commandExists("aws");
    }

    public List<FindingDraft> scan(String region, String profile) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) {
            findings.add(finding("AWS CLI not installed — live CLOUD_ZT skipped",
                    "ZT_CLOUD_TOOL_MISSING", Severity.INFO, "aws:" + region,
                    "Install AWS CLI v2 and configure read-only credentials, or scan IaC paths with CLOUD_ZT.",
                    "brew install awscli / pip install awscli"));
            return findings;
        }

        findings.addAll(scanSecurityGroups(region, profile));
        findings.addAll(scanRestApis(region, profile));
        findings.addAll(scanHttpApis(region, profile));
        findings.addAll(scanLoadBalancers(region, profile));
        findings.addAll(scanPublicBuckets(region, profile));
        findings.addAll(scanPublicRds(region, profile));
        findings.addAll(scanWildcardIam(region, profile));

        boolean onlyInfo = findings.stream().allMatch(f -> f.getSeverity() == Severity.INFO);
        if (findings.isEmpty() || onlyInfo && findings.stream().noneMatch(f ->
                "ZT_CLOUD_TOOL_MISSING".equals(f.getSubCategory()))) {
            findings.add(finding("AWS live Zero Trust scan completed",
                    "ZT_CLOUD_OK", Severity.INFO, "aws:" + region,
                    "Security groups, API Gateway, LBs, S3, RDS, and IAM wildcards inspected.",
                    "Re-run on schedule."));
        }
        return findings;
    }

    private List<FindingDraft> scanSecurityGroups(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode root = awsJson(region, profile, List.of("ec2", "describe-security-groups"));
        if (root == null) {
            return out;
        }
        JsonNode groups = root.path("SecurityGroups");
        if (!groups.isArray()) {
            return out;
        }
        for (JsonNode g : groups) {
            String groupId = g.path("GroupId").asText();
            String name = g.path("GroupName").asText(groupId);
            JsonNode perms = g.path("IpPermissions");
            if (!perms.isArray()) {
                continue;
            }
            for (JsonNode p : perms) {
                int from = p.path("FromPort").asInt(-1);
                int to = p.path("ToPort").asInt(-1);
                String proto = p.path("IpProtocol").asText("");
                boolean open = false;
                for (JsonNode range : p.path("IpRanges")) {
                    if ("0.0.0.0/0".equals(range.path("CidrIp").asText())) {
                        open = true;
                    }
                }
                for (JsonNode range : p.path("Ipv6Ranges")) {
                    if ("::/0".equals(range.path("CidrIpv6").asText())) {
                        open = true;
                    }
                }
                if (open) {
                    Severity sev = isSensitivePort(from, to, proto) ? Severity.CRITICAL : Severity.HIGH;
                    out.add(finding("Security group open to Internet: " + name,
                            "ZT_CLOUD_OPEN_SG", sev, groupId,
                            "Ingress " + proto + " ports " + from + "-" + to + " allows 0.0.0.0/0 or ::/0.",
                            "Restrict CIDRs; put admin ports behind VPN/SSM; prefer private subnets."));
                }
            }
        }
        return out;
    }

    private List<FindingDraft> scanRestApis(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode apis = awsJson(region, profile, List.of("apigateway", "get-rest-apis"));
        if (apis == null || !apis.path("items").isArray()) {
            return out;
        }
        int checked = 0;
        for (JsonNode api : apis.path("items")) {
            if (checked++ >= 25) {
                break;
            }
            String apiId = api.path("id").asText();
            String apiName = api.path("name").asText(apiId);
            JsonNode resources = awsJson(region, profile,
                    List.of("apigateway", "get-resources", "--rest-api-id", apiId, "--limit", "50"));
            if (resources == null || !resources.path("items").isArray()) {
                continue;
            }
            for (JsonNode res : resources.path("items")) {
                String resourceId = res.path("id").asText();
                String path = res.path("path").asText("/");
                JsonNode methods = res.path("resourceMethods");
                if (!methods.isObject()) {
                    continue;
                }
                var fields = methods.fields();
                while (fields.hasNext()) {
                    var entry = fields.next();
                    String method = entry.getKey();
                    if ("OPTIONS".equalsIgnoreCase(method)) {
                        continue;
                    }
                    JsonNode methodDetail = awsJson(region, profile, List.of(
                            "apigateway", "get-method",
                            "--rest-api-id", apiId,
                            "--resource-id", resourceId,
                            "--http-method", method));
                    if (methodDetail == null) {
                        continue;
                    }
                    String auth = methodDetail.path("authorizationType").asText("NONE");
                    if ("NONE".equalsIgnoreCase(auth) || auth.isBlank()) {
                        out.add(finding("Unauthenticated API Gateway method: " + method + " " + path,
                                "ZT_CLOUD_UNPROTECTED_API", Severity.CRITICAL,
                                apiName + "/" + apiId + path,
                                "REST API method has authorizationType=NONE — publicly invokable if deployed stage is open.",
                                "Set AWS_IAM, COGNITO_USER_POOLS, CUSTOM, or JWT authorizer; deny anonymous."));
                    }
                }
            }
        }
        return out;
    }

    private List<FindingDraft> scanHttpApis(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode apis = awsJson(region, profile, List.of("apigatewayv2", "get-apis"));
        if (apis == null || !apis.path("Items").isArray()) {
            return out;
        }
        for (JsonNode api : apis.path("Items")) {
            String apiId = api.path("ApiId").asText();
            String name = api.path("Name").asText(apiId);
            String protocol = api.path("ProtocolType").asText("");
            JsonNode routes = awsJson(region, profile, List.of("apigatewayv2", "get-routes", "--api-id", apiId));
            if (routes == null || !routes.path("Items").isArray()) {
                continue;
            }
            for (JsonNode route : routes.path("Items")) {
                String key = route.path("RouteKey").asText();
                JsonNode auths = route.path("AuthorizationType");
                String auth = auths.isMissingNode() ? "NONE" : auths.asText("NONE");
                if ("NONE".equalsIgnoreCase(auth) || auth.isBlank()) {
                    // skip $default OPTIONS-like noise lightly
                    if (key.toUpperCase(Locale.ROOT).startsWith("OPTIONS ")) {
                        continue;
                    }
                    out.add(finding("HTTP API route without authorizer: " + key,
                            "ZT_CLOUD_UNPROTECTED_API", Severity.CRITICAL,
                            name + "/" + apiId,
                            "API Gateway v2 (" + protocol + ") route AuthorizationType=NONE.",
                            "Attach JWT/IAM/Lambda authorizer on every non-public route."));
                }
            }
        }
        return out;
    }

    private List<FindingDraft> scanPublicBuckets(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode buckets = awsJson(region, profile, List.of("s3api", "list-buckets"));
        if (buckets == null || !buckets.path("Buckets").isArray()) {
            return out;
        }
        int n = 0;
        for (JsonNode b : buckets.path("Buckets")) {
            if (n++ >= 40) break;
            String name = b.path("Name").asText();
            JsonNode status = awsJson(region, profile, List.of("s3api", "get-bucket-policy-status", "--bucket", name));
            if (status != null && status.path("PolicyStatus").path("IsPublic").asBoolean(false)) {
                out.add(finding("S3 bucket policy is public: " + name,
                        "ZT_CLOUD_PUBLIC_STORAGE", Severity.CRITICAL, "s3://" + name,
                        "Bucket policy status IsPublic=true.",
                        "Block public access; use VPC endpoints + IAM least privilege."));
            }
            JsonNode acl = awsJson(region, profile, List.of("s3api", "get-bucket-acl", "--bucket", name));
            if (acl != null && acl.path("Grants").isArray()) {
                for (JsonNode g : acl.path("Grants")) {
                    String uri = g.path("Grantee").path("URI").asText("");
                    if (uri.contains("AllUsers") || uri.contains("AuthenticatedUsers")) {
                        out.add(finding("S3 bucket ACL grants public access: " + name,
                                "ZT_CLOUD_PUBLIC_STORAGE", Severity.CRITICAL, "s3://" + name,
                                "ACL grantee " + uri + " permission=" + g.path("Permission").asText(),
                                "Remove public ACL grants; enable S3 Block Public Access."));
                    }
                }
            }
        }
        return out;
    }

    private List<FindingDraft> scanPublicRds(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode root = awsJson(region, profile, List.of("rds", "describe-db-instances"));
        if (root == null || !root.path("DBInstances").isArray()) return out;
        for (JsonNode db : root.path("DBInstances")) {
            if (db.path("PubliclyAccessible").asBoolean(false)) {
                String id = db.path("DBInstanceIdentifier").asText();
                out.add(finding("RDS instance publicly accessible: " + id,
                        "ZT_CLOUD_PUBLIC_DB", Severity.CRITICAL, id,
                        "RDS PubliclyAccessible=true.",
                        "Disable public accessibility; use private subnets + SG least privilege."));
            }
        }
        return out;
    }

    private List<FindingDraft> scanWildcardIam(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode roles = awsJson(region, profile, List.of("iam", "list-roles", "--max-items", "40"));
        if (roles == null || !roles.path("Roles").isArray()) return out;
        int n = 0;
        for (JsonNode role : roles.path("Roles")) {
            if (n++ >= 25) break;
            String name = role.path("RoleName").asText();
            JsonNode attached = awsJson(region, profile,
                    List.of("iam", "list-attached-role-policies", "--role-name", name));
            if (attached == null) continue;
            for (JsonNode p : attached.path("AttachedPolicies")) {
                String arn = p.path("PolicyArn").asText();
                if (arn.endsWith("/AdministratorAccess") || arn.contains("PowerUserAccess")) {
                    out.add(finding("IAM role with broad managed policy: " + name,
                            "ZT_CLOUD_IAM_WILDCARD", Severity.HIGH, name,
                            "Attached managed policy " + arn,
                            "Replace with least-privilege custom policies."));
                }
            }
            JsonNode inline = awsJson(region, profile,
                    List.of("iam", "list-role-policies", "--role-name", name));
            if (inline == null) continue;
            for (JsonNode pn : inline.path("PolicyNames")) {
                String policyName = pn.asText();
                JsonNode doc = awsJson(region, profile,
                        List.of("iam", "get-role-policy", "--role-name", name, "--policy-name", policyName));
                if (doc == null) continue;
                String document = doc.path("PolicyDocument").toString();
                if (document.contains("\"Action\":\"*\"") || document.contains("\"Action\": \"*\"")
                        || document.contains("\"Resource\":\"*\"") || document.contains("\"Resource\": \"*\"")) {
                    out.add(finding("IAM inline policy uses wildcard: " + name + "/" + policyName,
                            "ZT_CLOUD_IAM_WILDCARD", Severity.HIGH, name + "/" + policyName,
                            "Inline policy contains Action:* and/or Resource:*.",
                            "Scope actions and resources to the minimum required."));
                }
            }
        }
        return out;
    }

    private List<FindingDraft> scanLoadBalancers(String region, String profile) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode lbs = awsJson(region, profile, List.of("elbv2", "describe-load-balancers"));
        if (lbs == null || !lbs.path("LoadBalancers").isArray()) {
            return out;
        }
        for (JsonNode lb : lbs.path("LoadBalancers")) {
            String scheme = lb.path("Scheme").asText("");
            if ("internet-facing".equalsIgnoreCase(scheme)) {
                String name = lb.path("LoadBalancerName").asText();
                String arn = lb.path("LoadBalancerArn").asText(name);
                out.add(finding("Internet-facing load balancer: " + name,
                        "ZT_CLOUD_PUBLIC_EDGE", Severity.HIGH, arn,
                        "ELBv2 scheme is internet-facing.",
                        "Confirm WAF + auth at edge; prefer internal scheme for private services."));
            }
        }
        return out;
    }

    private JsonNode awsJson(String region, String profile, List<String> subcommand) {
        List<String> cmd = new ArrayList<>();
        cmd.add("aws");
        cmd.addAll(subcommand);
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
            log.debug("AWS CLI failed {}: {}", subcommand, out.stderr());
            return null;
        }
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            log.debug("AWS JSON parse failed: {}", e.getMessage());
            return null;
        }
    }

    private boolean isSensitivePort(int from, int to, String proto) {
        if ("-1".equals(proto) || "*".equals(proto)) {
            return true;
        }
        if (from < 0 && to < 0) {
            return true; // all ports
        }
        for (int p : List.of(22, 3389, 3306, 5432, 6379, 27017, 9200, 11211)) {
            if (from <= p && to >= p) {
                return true;
            }
        }
        return false;
    }

    private FindingDraft finding(String title, String sub, Severity severity, String location,
                                 String description, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(description)
                .setSeverity(severity)
                .setCategory(FindingCategory.ZERO_TRUST)
                .setSubCategory(sub)
                .setExposure(sub.contains("OPEN") || sub.contains("UNPROTECTED") || sub.contains("PUBLIC")
                        ? Exposure.PUBLIC : Exposure.UNKNOWN)
                .setLocation(location)
                .setRemediation(remediation)
                .setComplianceTags("ZERO-TRUST|AWS|" + sub)
                .setEngineUsed("aws-cli-cloud-zt@0.1")
                .setRawTool("aws-cli")
                .setFingerprint("czt|aws|" + sub + "|" + title + "|" + location);
    }
}
