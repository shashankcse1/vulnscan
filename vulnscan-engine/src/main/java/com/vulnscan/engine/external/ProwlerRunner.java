package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

/**
 * Open-source multi-cloud CIS/CSPM via Prowler (Wiz compliance depth without proprietary sensors).
 */
@Component
public class ProwlerRunner {

    private static final Logger log = LoggerFactory.getLogger(ProwlerRunner.class);

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();
    private volatile String lastError;

    public ProwlerRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getProwlerPath());
    }

    /** Error message from the most recent {@link #scan} call, or {@code null} when it succeeded (or wasn't run). */
    public String lastError() {
        return lastError;
    }

    public List<FindingDraft> scan(String provider, String regionOrProject) {
        return scan(provider, regionOrProject, null);
    }

    /** Wave 114 — optional {@code checks} (comma-separated) maps to Prowler {@code --checks}. */
    public List<FindingDraft> scan(String provider, String regionOrProject, String checks) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) {
            lastError = "prowler not available on PATH";
            return findings;
        }
        lastError = null;
        String tool = properties.getTools().getProwlerPath();
        String p = provider == null ? "aws" : provider.toLowerCase(Locale.ROOT);
        try {
            Path outDir = Files.createTempDirectory("vulnscan-prowler");
            List<String> cmd = new ArrayList<>();
            cmd.add(tool);
            cmd.add(p);
            if ("aws".equals(p) && regionOrProject != null && !regionOrProject.isBlank()) {
                cmd.add("-f");
                cmd.add(regionOrProject);
            }
            if (checks != null && !checks.isBlank()) {
                cmd.add("--checks");
                cmd.add(checks.trim());
            }
            cmd.add("-M");
            cmd.add("json");
            cmd.add("-o");
            cmd.add(outDir.toString());
            ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 600);
            if (!out.success()) {
                lastError = "prowler exited " + out.exitCode()
                        + (out.stderr() == null || out.stderr().isBlank() ? "" : ": " + truncate(out.stderr()));
                log.warn("Prowler scan for provider={} region={} failed: {}", p, regionOrProject, lastError);
            }
            findings.addAll(parseJson(out.stdout()));
            if (findings.isEmpty()) {
                try (Stream<Path> walk = Files.walk(outDir)) {
                    for (Path f : walk.filter(x -> x.toString().endsWith(".json")).limit(5).toList()) {
                        findings.addAll(parseJson(Files.readString(f)));
                        if (!findings.isEmpty()) break;
                    }
                }
            }
        } catch (Exception e) {
            lastError = e.getMessage();
            log.warn("Prowler scan for provider={} region={} threw: {}", p, regionOrProject, e.getMessage(), e);
        }
        return findings;
    }

    public List<FindingDraft> parseJson(String json) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) return findings;
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode arr = root.isArray() ? root : root.path("findings");
            if (!arr.isArray() && root.has("Checks")) arr = root.path("Checks");
            if (!arr.isArray()) {
                // single finding object
                if (root.has("Status") || root.has("status") || root.has("CheckID")) {
                    addIfFail(root, findings);
                }
                return findings;
            }
            for (JsonNode n : arr) {
                if (findings.size() >= 250) break;
                addIfFail(n, findings);
            }
        } catch (Exception e) {
            log.warn("Failed to parse Prowler JSON output: {}", e.getMessage());
        }
        return findings;
    }

    private static String truncate(String s) {
        return s.length() > 300 ? s.substring(0, 300) + "…" : s;
    }

    private void addIfFail(JsonNode n, List<FindingDraft> findings) {
        String status = n.path("Status").asText(n.path("status").asText("")).toUpperCase(Locale.ROOT);
        if (!(status.contains("FAIL") || "FAILED".equals(status))) return;
        String id = n.path("CheckID").asText(n.path("check_id").asText(n.path("CheckID").asText("PROWLER")));
        String title = n.path("CheckTitle").asText(n.path("check_title").asText(id));
        String sev = n.path("Severity").asText(n.path("severity").asText("medium"));
        String resource = n.path("ResourceId").asText(n.path("resource_id").asText(
                n.path("ResourceArn").asText("")));
        String region = n.path("Region").asText(n.path("region").asText(""));
        findings.add(new FindingDraft()
                .setTitle(id + ": " + title)
                .setDescription(n.path("StatusExtended").asText(n.path("status_extended").asText(title)))
                .setSeverity(mapSev(sev))
                .setCategory(FindingCategory.MISCONFIG)
                .setSubCategory("CSPM_PROWLER")
                .setLocation((region.isBlank() ? "" : region + "|") + resource)
                .setComplianceTags("CIS|PROWLER|" + id)
                .setRemediation(n.path("Remediation").path("Recommendation").path("Text")
                        .asText(n.path("remediation").asText("Remediate Prowler check " + id)))
                .setEngineUsed("prowler")
                .setRawTool("prowler")
                .setFingerprint("prowler|" + id + "|" + resource));
    }

    private static Severity mapSev(String s) {
        return switch (s == null ? "" : s.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW", "INFORMATIONAL", "INFO" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
