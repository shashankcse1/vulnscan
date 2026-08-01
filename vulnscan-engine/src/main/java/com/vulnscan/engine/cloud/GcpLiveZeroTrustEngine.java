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

/**
 * Live GCP Zero Trust / CSPM checks via gcloud (read-only).
 */
@Component
public class GcpLiveZeroTrustEngine {

    private static final Logger log = LoggerFactory.getLogger(GcpLiveZeroTrustEngine.class);
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public GcpLiveZeroTrustEngine(ProcessRunner processRunner) {
        this.processRunner = processRunner;
    }

    public boolean available() {
        return processRunner.commandExists("gcloud");
    }

    public List<FindingDraft> scan(String project) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) {
            findings.add(finding("gcloud not installed — live GCP CLOUD_ZT skipped",
                    "ZT_CLOUD_TOOL_MISSING", Severity.INFO, "gcp",
                    "Install Google Cloud SDK and authenticate a read-only identity.",
                    "gcloud auth login && gcloud config set project <id>"));
            return findings;
        }
        findings.addAll(scanFirewalls(project));
        findings.addAll(scanBuckets(project));
        findings.addAll(scanForwardingRules(project));
        findings.addAll(scanCloudSql(project));
        if (findings.isEmpty()) {
            findings.add(finding("GCP live Zero Trust/CSPM scan completed",
                    "ZT_CLOUD_OK", Severity.INFO, "gcp:" + project,
                    "Firewalls, bucket IAM, forwarding rules, and Cloud SQL inspected.",
                    "Re-run on schedule."));
        }
        return findings;
    }

    private List<FindingDraft> scanFirewalls(String project) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode rules = gcloudJson(project, List.of("compute", "firewall-rules", "list", "--format=json"));
        if (rules == null || !rules.isArray()) return out;
        for (JsonNode rule : rules) {
            boolean disabled = rule.path("disabled").asBoolean(false);
            if (disabled) continue;
            String direction = rule.path("direction").asText("INGRESS");
            if (!"INGRESS".equalsIgnoreCase(direction)) continue;
            JsonNode ranges = rule.path("sourceRanges");
            boolean open = false;
            if (ranges.isArray()) {
                for (JsonNode r : ranges) {
                    if ("0.0.0.0/0".equals(r.asText()) || "::/0".equals(r.asText())) open = true;
                }
            }
            if (open) {
                out.add(finding("GCP firewall open to Internet: " + rule.path("name").asText(),
                        "ZT_CLOUD_OPEN_SG", Severity.CRITICAL, rule.path("selfLink").asText(),
                        "sourceRanges includes 0.0.0.0/0; allows=" + rule.path("allowed"),
                        "Restrict sourceRanges; use IAP for admin access."));
            }
        }
        return out;
    }

    private List<FindingDraft> scanBuckets(String project) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode buckets = gcloudJson(project, List.of("storage", "buckets", "list", "--format=json"));
        if (buckets == null || !buckets.isArray()) return out;
        int n = 0;
        for (JsonNode b : buckets) {
            if (n++ >= 30) break;
            String name = b.path("name").asText();
            ProcessRunner.ProcessOutcome iam = processRunner.run(
                    List.of("gcloud", "storage", "buckets", "get-iam-policy", "gs://" + name, "--format=json"),
                    60);
            if (!iam.success()) continue;
            try {
                JsonNode policy = mapper.readTree(iam.stdout());
                for (JsonNode binding : policy.path("bindings")) {
                    String role = binding.path("role").asText();
                    for (JsonNode member : binding.path("members")) {
                        String m = member.asText();
                        if (m.contains("allUsers") || m.contains("allAuthenticatedUsers")) {
                            out.add(finding("GCS bucket publicly accessible: " + name,
                                    "ZT_CLOUD_PUBLIC_STORAGE", Severity.CRITICAL, "gs://" + name,
                                    "IAM binding " + role + " to " + m,
                                    "Remove allUsers/allAuthenticatedUsers; use uniform bucket-level access + VPC-SC."));
                        }
                    }
                }
            } catch (Exception e) {
                log.debug("bucket iam parse: {}", e.getMessage());
            }
        }
        return out;
    }

    private List<FindingDraft> scanCloudSql(String project) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode instances = gcloudJson(project, List.of("sql", "instances", "list", "--format=json"));
        if (instances == null || !instances.isArray()) return out;
        for (JsonNode inst : instances) {
            String name = inst.path("name").asText();
            JsonNode ipConfig = inst.path("settings").path("ipConfiguration");
            if (ipConfig.path("ipv4Enabled").asBoolean(false)) {
                boolean open = false;
                for (JsonNode net : ipConfig.path("authorizedNetworks")) {
                    if ("0.0.0.0/0".equals(net.path("value").asText())) open = true;
                }
                Severity sev = open ? Severity.CRITICAL : Severity.HIGH;
                out.add(finding("Cloud SQL has public IPv4: " + name,
                        "ZT_CLOUD_PUBLIC_DB", sev, name,
                        open ? "ipv4Enabled with authorizedNetworks 0.0.0.0/0."
                                : "ipv4Enabled=true — public IP assigned.",
                        "Disable public IP; use private IP / Cloud SQL Auth Proxy."));
            }
        }
        return out;
    }

    private List<FindingDraft> scanForwardingRules(String project) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode rules = gcloudJson(project, List.of("compute", "forwarding-rules", "list", "--format=json"));
        if (rules == null || !rules.isArray()) return out;
        for (JsonNode rule : rules) {
            String scheme = rule.path("loadBalancingScheme").asText("");
            if ("EXTERNAL".equalsIgnoreCase(scheme) || "EXTERNAL_MANAGED".equalsIgnoreCase(scheme)) {
                out.add(finding("GCP external load balancer: " + rule.path("name").asText(),
                        "ZT_CLOUD_PUBLIC_EDGE", Severity.HIGH, rule.path("selfLink").asText(),
                        "Forwarding rule scheme=" + scheme + " IP=" + rule.path("IPAddress").asText(),
                        "Confirm Cloud Armor + IAP/OIDC; prefer INTERNAL for private services."));
            }
        }
        return out;
    }

    private JsonNode gcloudJson(String project, List<String> sub) {
        List<String> cmd = new ArrayList<>();
        cmd.add("gcloud");
        cmd.addAll(sub);
        if (project != null && !project.isBlank()) {
            cmd.add("--project");
            cmd.add(project);
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 120);
        if (!out.success()) {
            log.debug("gcloud failed {}: {}", sub, out.stderr());
            return null;
        }
        try {
            return mapper.readTree(out.stdout());
        } catch (Exception e) {
            return null;
        }
    }

    private FindingDraft finding(String title, String sub, Severity severity, String location,
                                 String description, String remediation) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(description)
                .setSeverity(severity)
                .setCategory(FindingCategory.ZERO_TRUST)
                .setSubCategory(sub)
                .setExposure(sub.contains("OPEN") || sub.contains("PUBLIC") ? Exposure.PUBLIC : Exposure.UNKNOWN)
                .setLocation(location)
                .setRemediation(remediation)
                .setComplianceTags("ZERO-TRUST|GCP|CSPM|" + sub)
                .setEngineUsed("gcloud-cloud-zt@0.1")
                .setRawTool("gcloud")
                .setFingerprint("czt|gcp|" + sub + "|" + title + "|" + location);
    }
}
