package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Open-source container CVE scan via Grype (Anchore) — Trivy fallback path.
 */
@Component
public class GrypeRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public GrypeRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getGrypePath());
    }

    public List<FindingDraft> scan(String target) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available() || target == null || target.isBlank()) return findings;
        String tool = properties.getTools().getGrypePath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        Path path = Path.of(target);
        if (Files.exists(path) && Files.isDirectory(path)) {
            cmd.add("dir:" + path.toAbsolutePath());
        } else {
            cmd.add(target);
        }
        cmd.add("-o");
        cmd.add("json");
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
        findings.addAll(parseJson(out.stdout()));
        return findings;
    }

    public List<FindingDraft> parseJson(String json) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) return findings;
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode matches = root.path("matches");
            if (!matches.isArray()) return findings;
            for (JsonNode m : matches) {
                if (findings.size() >= 200) break;
                JsonNode vuln = m.path("vulnerability");
                String cve = vuln.path("id").asText("");
                if (cve.isBlank()) continue;
                String pkg = m.path("artifact").path("name").asText("");
                String ver = m.path("artifact").path("version").asText("");
                String sev = vuln.path("severity").asText("Medium");
                findings.add(new FindingDraft()
                        .setTitle(cve + (pkg.isBlank() ? "" : " in " + pkg))
                        .setDescription(vuln.path("description").asText(cve))
                        .setSeverity(mapSev(sev))
                        .setCategory(FindingCategory.CVE)
                        .setSubCategory("CONTAINER_GRYPE")
                        .setCveId(cve)
                        .setPackageName(pkg)
                        .setLocation(pkg + "@" + ver)
                        .setComplianceTags("CONTAINER|GRYPE|CVE")
                        .setRemediation("Upgrade " + pkg + " or rebuild image with patched base.")
                        .setEngineUsed("grype")
                        .setRawTool("grype")
                        .setFingerprint("grype|" + cve + "|" + pkg + "|" + ver));
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private static Severity mapSev(String s) {
        return switch (s == null ? "" : s.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW", "NEGLIGIBLE", "UNKNOWN" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
