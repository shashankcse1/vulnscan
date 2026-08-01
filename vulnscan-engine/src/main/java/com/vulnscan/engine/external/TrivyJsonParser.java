package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

@Component
public class TrivyJsonParser {

    private final ObjectMapper mapper = new ObjectMapper();

    public List<FindingDraft> parseImageOrFsReport(String json, String engineLabel) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) {
            return findings;
        }
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode results = root.has("Results") ? root.get("Results") : root;
            if (!results.isArray()) {
                return findings;
            }
            for (JsonNode result : results) {
                String target = text(result, "Target");
                JsonNode vulns = result.get("Vulnerabilities");
                if (vulns != null && vulns.isArray()) {
                    for (JsonNode v : vulns) {
                        String sev = text(v, "Severity");
                        findings.add(new FindingDraft()
                                .setTitle(text(v, "VulnerabilityID") + " in " + text(v, "PkgName"))
                                .setDescription(text(v, "Description"))
                                .setSeverity(mapSeverity(sev))
                                .setCategory(FindingCategory.CVE)
                                .setCveId(text(v, "VulnerabilityID"))
                                .setPackageName(text(v, "PkgName"))
                                .setPackageVersion(text(v, "InstalledVersion"))
                                .setLocation(target)
                                .setRemediation(emptyToNull(text(v, "FixedVersion")) == null
                                        ? "No fixed version reported"
                                        : "Upgrade to " + text(v, "FixedVersion"))
                                .setEngineUsed(engineLabel)
                                .setRawTool("trivy")
                                .setFingerprint("trivy|" + text(v, "VulnerabilityID") + "|"
                                        + text(v, "PkgName") + "|" + text(v, "InstalledVersion") + "|" + target));
                    }
                }
                JsonNode misconfigs = result.get("Misconfigurations");
                if (misconfigs != null && misconfigs.isArray()) {
                    for (JsonNode m : misconfigs) {
                        findings.add(new FindingDraft()
                                .setTitle(text(m, "Title"))
                                .setDescription(text(m, "Message"))
                                .setSeverity(mapSeverity(text(m, "Severity")))
                                .setCategory(FindingCategory.MISCONFIG)
                                .setLocation(target + (m.has("CauseMetadata") ? ":" + text(m.get("CauseMetadata"), "StartLine") : ""))
                                .setRemediation(text(m, "Resolution"))
                                .setComplianceTags(joinIds(m.get("References")))
                                .setEngineUsed(engineLabel)
                                .setRawTool("trivy")
                                .setFingerprint("trivy-misconfig|" + text(m, "ID") + "|" + target));
                    }
                }
                JsonNode secrets = result.get("Secrets");
                if (secrets != null && secrets.isArray()) {
                    for (JsonNode s : secrets) {
                        findings.add(new FindingDraft()
                                .setTitle("Secret: " + text(s, "Title"))
                                .setDescription("Secret detected by Trivy (value redacted).")
                                .setSeverity(mapSeverity(text(s, "Severity")))
                                .setCategory(FindingCategory.SECRET)
                                .setLocation(target + ":" + text(s, "StartLine"))
                                .setRedacted(true)
                                .setRawEvidence("***REDACTED***")
                                .setRemediation("Rotate credential and remove from image/layers.")
                                .setEngineUsed(engineLabel)
                                .setRawTool("trivy")
                                .setFingerprint("trivy-secret|" + text(s, "RuleID") + "|" + target + "|" + text(s, "StartLine")));
                    }
                }
            }
        } catch (Exception ignored) {
            // caller handles empty
        }
        return findings;
    }

    private String joinIds(JsonNode refs) {
        if (refs == null || !refs.isArray()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        Iterator<JsonNode> it = refs.elements();
        while (it.hasNext()) {
            if (!sb.isEmpty()) {
                sb.append(",");
            }
            sb.append(it.next().asText());
        }
        return sb.toString();
    }

    private Severity mapSeverity(String severity) {
        if (severity == null) {
            return Severity.MEDIUM;
        }
        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "MEDIUM" -> Severity.MEDIUM;
            case "LOW" -> Severity.LOW;
            default -> Severity.INFO;
        };
    }

    private String text(JsonNode node, String field) {
        if (node == null || !node.has(field) || node.get(field).isNull()) {
            return "";
        }
        return node.get(field).asText("");
    }

    private String emptyToNull(String value) {
        return value == null || value.isBlank() ? null : value;
    }
}
