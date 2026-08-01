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
public class SemgrepRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public SemgrepRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getSemgrepPath());
    }

    public List<FindingDraft> scan(Path root) {
        return scan(root, List.of("auto"));
    }

    /** Wave 67 — honor resolved Semgrep --config list (registry / path / auto). */
    public List<FindingDraft> scan(Path root, List<String> configs) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getSemgrepPath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        cmd.add("scan");
        List<String> effective = configs == null || configs.isEmpty() ? List.of("auto") : configs;
        for (String c : effective) {
            if (c == null || c.isBlank()) continue;
            cmd.add("--config");
            cmd.add(c.trim());
        }
        if (!cmd.contains("--config")) {
            cmd.add("--config");
            cmd.add("auto");
        }
        cmd.add("--json");
        cmd.add("--quiet");
        cmd.add(root.toAbsolutePath().toString());
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
        // semgrep returns exit 1 when findings exist
        if (out.stdout() == null || out.stdout().isBlank()) return findings;
        try {
            JsonNode rootNode = mapper.readTree(out.stdout());
            JsonNode results = rootNode.path("results");
            if (!results.isArray()) return findings;
            for (JsonNode r : results) {
                String check = r.path("check_id").asText("semgrep");
                String msg = r.path("extra").path("message").asText(check);
                String path = r.path("path").asText("");
                int line = r.path("start").path("line").asInt(0);
                String sev = r.path("extra").path("severity").asText("WARNING");
                findings.add(new FindingDraft()
                        .setTitle(check)
                        .setDescription(msg)
                        .setSeverity(mapSev(sev))
                        .setCategory(FindingCategory.SAST)
                        .setLocation(path + (line > 0 ? ":" + line : ""))
                        .setRemediation("Review Semgrep rule " + check + " and apply recommended fix.")
                        .setEngineUsed("semgrep")
                        .setRawTool("semgrep")
                        .setFingerprint("semgrep|" + check + "|" + path + "|" + line));
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private Severity mapSev(String s) {
        return switch (s.toUpperCase()) {
            case "ERROR", "CRITICAL" -> Severity.CRITICAL;
            case "WARNING", "HIGH" -> Severity.HIGH;
            case "INFO", "LOW" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
