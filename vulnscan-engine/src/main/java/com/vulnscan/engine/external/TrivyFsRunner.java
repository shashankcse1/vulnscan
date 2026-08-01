package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

@Component
public class TrivyFsRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public TrivyFsRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getTrivyPath());
    }

    public List<FindingDraft> scan(Path root) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getTrivyPath();
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                tool, "fs", "--format", "json", "--quiet", root.toAbsolutePath().toString()
        ), 300);
        if (out.stdout() == null || out.stdout().isBlank()) return findings;
        try {
            JsonNode rootNode = mapper.readTree(out.stdout());
            JsonNode results = rootNode.path("Results");
            if (!results.isArray()) return findings;
            for (JsonNode result : results) {
                String target = result.path("Target").asText("");
                JsonNode vulns = result.path("Vulnerabilities");
                if (!vulns.isArray()) continue;
                for (JsonNode v : vulns) {
                    String id = v.path("VulnerabilityID").asText("");
                    String pkg = v.path("PkgName").asText("");
                    String installed = v.path("InstalledVersion").asText("");
                    String fixed = v.path("FixedVersion").asText("");
                    String sev = v.path("Severity").asText("MEDIUM");
                    String title = v.path("Title").asText(id);
                    findings.add(new FindingDraft()
                            .setTitle(title.isBlank() ? id : title)
                            .setDescription(v.path("Description").asText(""))
                            .setSeverity(mapSev(sev))
                            .setCategory(FindingCategory.SCA)
                            .setCveId(id.startsWith("CVE-") ? id : null)
                            .setPackageName(pkg)
                            .setPackageVersion(installed)
                            .setLocation(target)
                            .setRemediation(fixed.isBlank() ? "Upgrade " + pkg : "Upgrade " + pkg + " to " + fixed)
                            .setEngineUsed("trivy-fs")
                            .setRawTool("trivy")
                            .setFingerprint("trivy-fs|" + id + "|" + pkg + "|" + installed));
                }
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private Severity mapSev(String s) {
        return switch (s.toUpperCase()) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW" -> Severity.LOW;
            case "UNKNOWN", "INFO" -> Severity.INFO;
            default -> Severity.MEDIUM;
        };
    }
}
