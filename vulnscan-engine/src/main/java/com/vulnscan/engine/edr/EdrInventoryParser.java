package com.vulnscan.engine.edr;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Parses CrowdStrike / Defender / generic XDR inventory & alert JSON into AGENT_GAP findings.
 */
@Component
public class EdrInventoryParser {

    private final ObjectMapper mapper = new ObjectMapper();

    public List<FindingDraft> parseFile(Path path, String format) {
        try {
            if (!Files.isRegularFile(path)) return List.of();
            return parse(Files.readString(path), format);
        } catch (Exception e) {
            return List.of(info("EDR import failed", e.getMessage()));
        }
    }

    public List<FindingDraft> parse(String json, String format) {
        List<FindingDraft> out = new ArrayList<>();
        if (json == null || json.isBlank()) return out;
        try {
            JsonNode root = mapper.readTree(json);
            String fmt = format == null ? "auto" : format.toLowerCase(Locale.ROOT);
            if ("auto".equals(fmt)) {
                if (root.has("resources") || root.path("meta").has("quota")) fmt = "crowdstrike";
                else if (root.has("value") && root.path("@odata.context").asText("").contains("microsoft")) fmt = "defender";
                else fmt = "xdr";
            }
            switch (fmt) {
                case "crowdstrike" -> out.addAll(parseCrowdStrike(root));
                case "defender" -> out.addAll(parseDefender(root));
                default -> out.addAll(parseGenericXdr(root));
            }
        } catch (Exception e) {
            out.add(info("EDR JSON parse failed", e.getMessage()));
        }
        return out;
    }

    private List<FindingDraft> parseCrowdStrike(JsonNode root) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode resources = root.path("resources");
        if (!resources.isArray()) resources = root.path("devices");
        if (!resources.isArray()) return out;
        for (JsonNode d : resources) {
            String hostname = d.path("hostname").asText(d.path("device_id").asText("host"));
            String status = d.path("status").asText(d.path("agent_status").asText(""));
            boolean reduced = d.path("reduced_functionality_mode").asText("no").equalsIgnoreCase("yes")
                    || "containment_pending".equalsIgnoreCase(status);
            if ("offline".equalsIgnoreCase(status) || reduced) {
                out.add(gap("EDR agent unhealthy: " + hostname, "AGENT_UNHEALTHY", Severity.HIGH, hostname,
                        "CrowdStrike device status=" + status + " reduced=" + reduced,
                        "Restore sensor connectivity; exit reduced functionality mode."));
            }
            String lastSeen = d.path("last_seen").asText("");
            if (d.path("agent_version").asText("").isBlank() && d.path("platform_name").asText("").isBlank()) {
                out.add(gap("EDR coverage missing for host: " + hostname, "EDR_MISSING", Severity.CRITICAL, hostname,
                        "Host present in inventory without agent metadata.",
                        "Deploy EDR sensor / approve installation."));
            }
            // Alerts embedded
            for (JsonNode alert : d.path("alerts")) {
                out.add(gap("EDR alert: " + alert.path("name").asText("alert") + " on " + hostname,
                        "EDR_ALERT", mapCsSeverity(alert.path("severity").asText("medium")), hostname,
                        alert.path("description").asText("CrowdStrike alert"),
                        "Triage in EDR console; contain host if confirmed malicious."));
            }
            if (!lastSeen.isBlank()) {
                // keep lastSeen for evidence only
            }
        }
        JsonNode alerts = root.path("alerts");
        if (alerts.isArray()) {
            for (JsonNode alert : alerts) {
                String host = alert.path("device").path("hostname").asText(alert.path("hostname").asText("unknown"));
                out.add(gap("EDR alert: " + alert.path("name").asText(alert.path("tactic").asText("alert")),
                        "EDR_ALERT", mapCsSeverity(alert.path("severity").asText("high")), host,
                        alert.path("description").asText("XDR/EDR alert"),
                        "Investigate and remediate per EDR playbook."));
            }
        }
        return out;
    }

    private List<FindingDraft> parseDefender(JsonNode root) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode value = root.path("value");
        if (!value.isArray()) return out;
        for (JsonNode d : value) {
            String name = d.path("computerDnsName").asText(d.path("id").asText("host"));
            String health = d.path("healthStatus").asText("");
            String onboarded = d.path("onboardingStatus").asText("");
            if (!"Active".equalsIgnoreCase(health) || !"Onboarded".equalsIgnoreCase(onboarded)) {
                out.add(gap("Defender agent gap: " + name, "EDR_MISSING", Severity.HIGH, name,
                        "healthStatus=" + health + " onboardingStatus=" + onboarded,
                        "Onboard device to Microsoft Defender for Endpoint."));
            }
            String risk = d.path("riskScore").asText("");
            if ("High".equalsIgnoreCase(risk) || "Critical".equalsIgnoreCase(risk)) {
                out.add(gap("Defender high risk device: " + name, "EDR_ALERT", Severity.CRITICAL, name,
                        "riskScore=" + risk + " exposure=" + d.path("exposureLevel").asText(""),
                        "Triage in Defender portal; isolate if compromised."));
            }
        }
        return out;
    }

    private List<FindingDraft> parseGenericXdr(JsonNode root) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode agents = root.path("agents");
        if (!agents.isArray()) agents = root.path("hosts");
        if (agents.isArray()) {
            for (JsonNode a : agents) {
                String name = a.path("hostname").asText(a.path("name").asText("host"));
                boolean installed = a.path("installed").asBoolean(a.path("agentInstalled").asBoolean(true));
                boolean healthy = a.path("healthy").asBoolean(!"offline".equalsIgnoreCase(a.path("status").asText()));
                if (!installed) {
                    out.add(gap("XDR agent missing: " + name, "EDR_MISSING", Severity.CRITICAL, name,
                            "Inventory reports agent not installed.",
                            "Install and enroll the runtime sensor."));
                } else if (!healthy) {
                    out.add(gap("XDR agent unhealthy: " + name, "AGENT_UNHEALTHY", Severity.HIGH, name,
                            "status=" + a.path("status").asText("unhealthy"),
                            "Restart sensor / check network to tenant."));
                }
            }
        }
        JsonNode alerts = root.path("alerts");
        if (alerts.isArray()) {
            for (JsonNode alert : alerts) {
                out.add(gap("XDR alert: " + alert.path("title").asText(alert.path("name").asText("alert")),
                        "EDR_ALERT", Severity.HIGH,
                        alert.path("hostname").asText("unknown"),
                        alert.path("description").asText("Runtime alert"),
                        "Follow XDR response playbook."));
            }
        }
        return out;
    }

    private Severity mapCsSeverity(String s) {
        return switch (s.toLowerCase(Locale.ROOT)) {
            case "critical", "80", "90", "100" -> Severity.CRITICAL;
            case "high", "70" -> Severity.HIGH;
            case "low", "20", "30" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }

    private FindingDraft gap(String title, String sub, Severity sev, String loc, String desc, String rem) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(sev)
                .setCategory(FindingCategory.AGENT_GAP)
                .setSubCategory(sub)
                .setLocation(loc)
                .setRemediation(rem)
                .setComplianceTags("EDR|XDR|" + sub)
                .setEngineUsed("edr-inventory@0.1")
                .setRawTool("edr-import")
                .setFingerprint("edr|" + sub + "|" + loc + "|" + title);
    }

    private FindingDraft info(String title, String desc) {
        return new FindingDraft()
                .setTitle(title)
                .setDescription(desc)
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setEngineUsed("edr-inventory@0.1")
                .setRawTool("edr-import")
                .setFingerprint("edr|info|" + title);
    }
}
