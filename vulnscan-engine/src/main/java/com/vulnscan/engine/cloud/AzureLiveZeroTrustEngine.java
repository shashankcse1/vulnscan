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
 * Live Azure Zero Trust / CSPM checks via Azure CLI (read-only).
 */
@Component
public class AzureLiveZeroTrustEngine {

    private static final Logger log = LoggerFactory.getLogger(AzureLiveZeroTrustEngine.class);
    private final ProcessRunner processRunner;
    private final ObjectMapper mapper = new ObjectMapper();

    public AzureLiveZeroTrustEngine(ProcessRunner processRunner) {
        this.processRunner = processRunner;
    }

    public boolean available() {
        return processRunner.commandExists("az");
    }

    public List<FindingDraft> scan(String subscription) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) {
            findings.add(finding("Azure CLI not installed — live Azure CLOUD_ZT skipped",
                    "ZT_CLOUD_TOOL_MISSING", Severity.INFO, "azure",
                    "Install Azure CLI and login with a read-only identity.",
                    "brew install azure-cli && az login"));
            return findings;
        }
        findings.addAll(scanNsgRules(subscription));
        findings.addAll(scanStorageAccounts(subscription));
        findings.addAll(scanPublicIps(subscription));
        findings.addAll(scanSqlServers(subscription));
        if (findings.isEmpty()) {
            findings.add(finding("Azure live Zero Trust/CSPM scan completed",
                    "ZT_CLOUD_OK", Severity.INFO, "azure:" + subscription,
                    "NSGs, storage, public IPs, and SQL public network access inspected.",
                    "Re-run on schedule."));
        }
        return findings;
    }

    private List<FindingDraft> scanNsgRules(String subscription) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode nsgs = azJson(base(subscription, "network", "nsg", "list"));
        if (nsgs == null || !nsgs.isArray()) {
            return out;
        }
        int n = 0;
        for (JsonNode nsg : nsgs) {
            if (n++ >= 40) break;
            String nsgId = nsg.path("id").asText();
            String name = nsg.path("name").asText(nsgId);
            JsonNode detailed = azJson(List.of("network", "nsg", "show", "--ids", nsgId, "-o", "json"));
            if (detailed == null) continue;
            JsonNode securityRules = detailed.path("securityRules");
            if (!securityRules.isArray()) continue;
            for (JsonNode rule : securityRules) {
                String access = rule.path("access").asText();
                String direction = rule.path("direction").asText();
                String source = rule.path("sourceAddressPrefix").asText("");
                if (!"Allow".equalsIgnoreCase(access) || !"Inbound".equalsIgnoreCase(direction)) continue;
                if ("*".equals(source) || "Internet".equalsIgnoreCase(source) || "0.0.0.0/0".equals(source)) {
                    out.add(finding("Azure NSG open inbound: " + name + "/" + rule.path("name").asText(),
                            "ZT_CLOUD_OPEN_SG", Severity.CRITICAL, nsgId,
                            "Inbound Allow from " + source + " ports "
                                    + rule.path("destinationPortRange").asText("*"),
                            "Restrict sourceAddressPrefix; prefer Private Link / App Gateway auth."));
                }
            }
        }
        return out;
    }

    private List<FindingDraft> scanStorageAccounts(String subscription) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode accounts = azJson(base(subscription, "storage", "account", "list"));
        if (accounts == null || !accounts.isArray()) return out;
        for (JsonNode acct : accounts) {
            String name = acct.path("name").asText();
            boolean allowBlobPublic = acct.path("allowBlobPublicAccess").asBoolean(false);
            String httpsOnly = acct.path("enableHttpsTrafficOnly").asText("true");
            if (allowBlobPublic) {
                out.add(finding("Azure storage allows blob public access: " + name,
                        "ZT_CLOUD_PUBLIC_STORAGE", Severity.CRITICAL, acct.path("id").asText(name),
                        "allowBlobPublicAccess=true — anonymous data exposure risk.",
                        "Set allowBlobPublicAccess=false; use private endpoints + Entra auth."));
            }
            if ("false".equalsIgnoreCase(httpsOnly)) {
                out.add(finding("Azure storage HTTPS-only disabled: " + name,
                        "ZT_CLOUD_ENCRYPTION", Severity.HIGH, acct.path("id").asText(name),
                        "enableHttpsTrafficOnly is false.",
                        "Enforce HTTPS-only traffic."));
            }
        }
        return out;
    }

    private List<FindingDraft> scanSqlServers(String subscription) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode servers = azJson(base(subscription, "sql", "server", "list"));
        if (servers == null || !servers.isArray()) return out;
        for (JsonNode s : servers) {
            String name = s.path("name").asText();
            String publicNetwork = s.path("publicNetworkAccess").asText("");
            if ("Enabled".equalsIgnoreCase(publicNetwork)) {
                out.add(finding("Azure SQL public network access enabled: " + name,
                        "ZT_CLOUD_PUBLIC_DB", Severity.HIGH, s.path("id").asText(name),
                        "publicNetworkAccess=Enabled.",
                        "Disable public network access; use private endpoints."));
            }
        }
        return out;
    }

    private List<FindingDraft> scanPublicIps(String subscription) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode ips = azJson(base(subscription, "network", "public-ip", "list"));
        if (ips == null || !ips.isArray()) return out;
        for (JsonNode ip : ips) {
            String addr = ip.path("ipAddress").asText("");
            if (!addr.isBlank()) {
                out.add(finding("Azure public IP allocated: " + ip.path("name").asText(addr),
                        "ZT_CLOUD_PUBLIC_EDGE", Severity.MEDIUM, ip.path("id").asText(addr),
                        "Public IP " + addr + " increases Internet exposure surface.",
                        "Confirm NSG/WAF/auth; prefer private connectivity where possible."));
            }
        }
        return out;
    }

    private List<String> base(String subscription, String... parts) {
        List<String> cmd = new ArrayList<>();
        cmd.add("az");
        for (String p : parts) cmd.add(p);
        if (subscription != null && !subscription.isBlank()) {
            cmd.add("--subscription");
            cmd.add(subscription);
        }
        cmd.add("-o");
        cmd.add("json");
        return cmd;
    }

    private JsonNode azJson(List<String> cmd) {
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 120);
        if (!out.success()) {
            log.debug("az failed {}: {}", cmd, out.stderr());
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
                .setExposure(sub.contains("OPEN") || sub.contains("PUBLIC") || sub.contains("UNPROTECTED")
                        ? Exposure.PUBLIC : Exposure.UNKNOWN)
                .setLocation(location)
                .setRemediation(remediation)
                .setComplianceTags("ZERO-TRUST|AZURE|CSPM|" + sub)
                .setEngineUsed("az-cli-cloud-zt@0.1")
                .setRawTool("az-cli")
                .setFingerprint("czt|azure|" + sub + "|" + title + "|" + location);
    }
}
