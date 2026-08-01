package com.vulnscan.engine.builtin;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Cloud Zero Trust analyzer for Infrastructure-as-Code (Terraform / CloudFormation / Bicep-ish).
 * Detects internet-open security controls and APIs without authorizers — offline, no cloud creds.
 */
@Component
public class BuiltinCloudZeroTrustEngine {

    private static final Pattern SG_OPEN = Pattern.compile(
            "(?is)(cidr_blocks|ipv6_cidr_blocks|source_address_prefix|source_address_prefixes|"
                    + "DestinationCidrBlock|CidrIp|CidrIpv6)\\s*[=:]\\s*\\[?\\s*[\"']?(0\\.0\\.0\\.0/0|::/0|\\*)[\"']?");
    private static final Pattern API_GW_NONE = Pattern.compile(
            "(?is)(authorization|AuthorizationType|authorization_type)\\s*[=:]\\s*[\"']?NONE[\"']?");
    private static final Pattern AWS_API_METHOD = Pattern.compile(
            "(?is)resource\\s+\"aws_api_gateway_method\"|AWS::ApiGateway::Method|aws_apigatewayv2_route");
    private static final Pattern LB_INTERNET = Pattern.compile(
            "(?is)(internal\\s*=\\s*false|Scheme\\s*[:=]\\s*[\"']?internet-facing|publicly_accessible\\s*=\\s*true)");
    private static final Pattern IAM_STAR = Pattern.compile(
            "(?is)(\"Action\"\\s*:\\s*\"\\*\"|actions\\s*=\\s*\\[\\s*\"\\*\"\\s*\\]|\"Resource\"\\s*:\\s*\"\\*\")");
    private static final Pattern AZURE_OPEN_NSG = Pattern.compile(
            "(?is)azurerm_network_security_rule[\\s\\S]{0,400}source_address_prefix\\s*=\\s*\"\\*\"");
    private static final Pattern GCP_OPEN_FW = Pattern.compile(
            "(?is)google_compute_firewall[\\s\\S]{0,500}source_ranges\\s*=\\s*\\[[\\s\\S]*?0\\.0\\.0\\.0/0");

    public List<FindingDraft> analyze(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!Files.exists(root)) {
            return findings;
        }
        try (Stream<Path> walk = Files.walk(root, 8)) {
            walk.filter(Files::isRegularFile)
                    .filter(this::interesting)
                    .limit(4000)
                    .forEach(path -> findings.addAll(scanFile(root, path)));
        } catch (Exception e) {
            findings.add(cloud("Cloud ZT IaC scan incomplete", "ZT_CLOUD_ERROR", Severity.INFO,
                    root.toString(), e.getMessage(), "Retry with a readable IaC directory."));
        }
        if (findings.isEmpty()) {
            findings.add(cloud("No cloud Zero Trust IaC findings", "ZT_CLOUD_OK", Severity.INFO,
                    root.toString(),
                    "No open CIDRs, unauthenticated API Gateway methods, or internet-facing LBs matched.",
                    "Continue live CLOUD_ZT scans against accounts you own."));
        }
        return findings;
    }

    private List<FindingDraft> scanFile(Path root, Path path) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            String content = Files.readString(path);
            String rel = root.relativize(path).toString();
            String lower = content.toLowerCase(Locale.ROOT);

            if (SG_OPEN.matcher(content).find()
                    && (lower.contains("security_group") || lower.contains("securitygroup")
                    || lower.contains("network_security") || lower.contains("firewall"))) {
                findings.add(cloud("Internet-open ingress (0.0.0.0/0 or *)",
                        "ZT_CLOUD_OPEN_SG", Severity.CRITICAL, rel,
                        "Security group / NSG / firewall allows traffic from the entire Internet.",
                        "Restrict CIDR to known networks; prefer private subnets + identity-aware access."));
            }

            if (AWS_API_METHOD.matcher(content).find() && API_GW_NONE.matcher(content).find()) {
                findings.add(cloud("API Gateway method without authorizer (NONE)",
                        "ZT_CLOUD_UNPROTECTED_API", Severity.CRITICAL, rel,
                        "Cloud API method authorizes NONE — violates Zero Trust explicit verification.",
                        "Attach IAM, Cognito, JWT, or Lambda authorizer; default deny anonymous."));
            } else if (API_GW_NONE.matcher(content).find()
                    && (lower.contains("apigateway") || lower.contains("api_gateway") || lower.contains("apim"))) {
                findings.add(cloud("API authorization set to NONE",
                        "ZT_CLOUD_UNPROTECTED_API", Severity.CRITICAL, rel,
                        "API authorization_type/AuthorizationType is NONE.",
                        "Require an authorizer on every route; block anonymous invoke."));
            }

            if (LB_INTERNET.matcher(content).find()
                    && (lower.contains("aws_lb") || lower.contains("aws_alb")
                    || lower.contains("loadbalancer") || lower.contains("application_gateway"))) {
                findings.add(cloud("Internet-facing load balancer",
                        "ZT_CLOUD_PUBLIC_EDGE", Severity.HIGH, rel,
                        "Load balancer is internet-facing / not internal.",
                        "Prefer internal LBs; put auth (OIDC/WAF/API authorizer) in front of public edges."));
            }

            if (IAM_STAR.matcher(content).find()
                    && (lower.contains("aws_iam") || lower.contains("\"effect\": \"allow\"")
                    || lower.contains("effect = \"allow\""))) {
                findings.add(cloud("Overly broad IAM Allow (Action/Resource *)",
                        "ZT_CLOUD_IAM_WILDCARD", Severity.HIGH, rel,
                        "Identity policy uses wildcard Action or Resource — breaks least privilege.",
                        "Scope actions and resources; use permission boundaries / SCPs."));
            }

            if (AZURE_OPEN_NSG.matcher(content).find()) {
                findings.add(cloud("Azure NSG rule open to Internet (*)",
                        "ZT_CLOUD_OPEN_SG", Severity.CRITICAL, rel,
                        "azurerm_network_security_rule allows source_address_prefix=*.",
                        "Restrict source prefixes; use Private Link / App Gateway with auth."));
            }
            if (GCP_OPEN_FW.matcher(content).find()) {
                findings.add(cloud("GCP firewall open to 0.0.0.0/0",
                        "ZT_CLOUD_OPEN_SG", Severity.CRITICAL, rel,
                        "google_compute_firewall source_ranges includes 0.0.0.0/0.",
                        "Restrict source_ranges; use IAP for admin access."));
            }

            Matcher cfnAuth = Pattern.compile("(?is)AuthorizationType\\s*:\\s*NONE").matcher(content);
            if (cfnAuth.find() && lower.contains("apigateway")) {
                findings.add(cloud("CloudFormation API Gateway AuthorizationType NONE",
                        "ZT_CLOUD_UNPROTECTED_API", Severity.CRITICAL, rel,
                        "AWS::ApiGateway method has AuthorizationType: NONE.",
                        "Set AWS_IAM, COGNITO_USER_POOLS, or CUSTOM authorizer."));
            }
            if ((lower.contains("aws_s3_bucket") || lower.contains("aws::s3::bucket"))
                    && (lower.contains("public-read") || lower.contains("allusers")
                    || lower.contains("block_public_acls = false")
                    || (lower.contains("publicaccessblockconfiguration") && lower.contains("false")))) {
                findings.add(cloud("S3 bucket appears publicly exposed",
                        "ZT_CLOUD_PUBLIC_STORAGE", Severity.CRITICAL, rel,
                        "Bucket ACL/public access block suggests anonymous read.",
                        "Enable Block Public Access; remove public ACLs/policies."));
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private FindingDraft cloud(String title, String sub, Severity severity, String location,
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
                .setComplianceTags("ZERO-TRUST|CLOUD|" + sub)
                .setEngineUsed("builtin-cloud-zt@0.1")
                .setRawTool("builtin-cloud-zt")
                .setFingerprint("czt|" + sub + "|" + title + "|" + location);
    }

    private boolean interesting(Path path) {
        String p = path.toString().replace('\\', '/').toLowerCase(Locale.ROOT);
        if (p.contains("/.git/") || p.contains("/node_modules/") || p.contains("/.terraform/")
                || p.contains("/target/") || p.contains("/dist/")) {
            return false;
        }
        String name = path.getFileName().toString().toLowerCase(Locale.ROOT);
        return name.endsWith(".tf") || name.endsWith(".tf.json") || name.endsWith(".yml")
                || name.endsWith(".yaml") || name.endsWith(".json") || name.endsWith(".template")
                || name.endsWith(".bicep") || name.endsWith(".cfn");
    }
}
