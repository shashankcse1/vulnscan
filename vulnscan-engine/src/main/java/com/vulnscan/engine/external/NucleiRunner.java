package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

@Component
public class NucleiRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public NucleiRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getNucleiPath());
    }

    public List<FindingDraft> scan(String target) {
        return scan(target, List.of("-severity", "critical,high,medium"));
    }

    /** Wave 73 — optional extra Nuclei CLI args from templateset resolve. */
    public List<FindingDraft> scan(String target, List<String> extraArgs) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available() || target == null || target.isBlank()) return findings;
        String tool = properties.getTools().getNucleiPath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        cmd.add("-u");
        cmd.add(target);
        cmd.add("-jsonl");
        cmd.add("-silent");
        boolean hasSeverity = false;
        if (extraArgs != null) {
            for (String a : extraArgs) {
                if (a != null && !a.isBlank()) {
                    if ("-severity".equals(a) || "-s".equals(a)) hasSeverity = true;
                    cmd.add(a);
                }
            }
        }
        if (!hasSeverity) {
            cmd.add("-severity");
            cmd.add("critical,high,medium");
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
        if (out.stdout() == null || out.stdout().isBlank()) return findings;
        for (String line : out.stdout().split("\n")) {
            if (line.isBlank()) continue;
            try {
                JsonNode n = mapper.readTree(line);
                String template = n.path("template-id").asText(n.path("templateID").asText("nuclei"));
                String name = n.path("info").path("name").asText(template);
                String sev = n.path("info").path("severity").asText("medium");
                String matched = n.path("matched-at").asText(n.path("host").asText(target));
                findings.add(new FindingDraft()
                        .setTitle(name)
                        .setDescription("Nuclei template " + template + " matched " + matched)
                        .setSeverity(mapSev(sev))
                        .setCategory(FindingCategory.DAST)
                        .setSubCategory(template)
                        .setLocation(matched)
                        .setRemediation("Review Nuclei template " + template + " and remediate the exposed issue.")
                        .setEngineUsed("nuclei")
                        .setRawTool("nuclei")
                        .setFingerprint("nuclei|" + template + "|" + matched));
            } catch (Exception ignored) {
            }
        }
        return findings;
    }

    private Severity mapSev(String s) {
        return switch (s.toLowerCase()) {
            case "critical" -> Severity.CRITICAL;
            case "high" -> Severity.HIGH;
            case "low", "info" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
