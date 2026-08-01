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
import java.util.UUID;

/**
 * OWASP ZAP baseline scan via zap.sh / zap-baseline.py when installed.
 */
@Component
public class ZapRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public ZapRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        String zap = properties.getTools().getZapPath();
        return processRunner.commandExists(zap)
                || processRunner.commandExists("zap-baseline.py")
                || processRunner.commandExists("docker");
    }

    public List<FindingDraft> scan(String url) {
        return scan(url, List.of());
    }

    /** Wave 75 — optional extra zap-baseline.py args from policy resolve. */
    public List<FindingDraft> scan(String url, List<String> extraArgs) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            Path report = Files.createTempFile("zap-" + UUID.randomUUID(), ".json");
            List<String> cmd;
            if (processRunner.commandExists("zap-baseline.py")) {
                cmd = new ArrayList<>(List.of("zap-baseline.py", "-t", url, "-J", report.toString()));
                appendExtras(cmd, extraArgs);
            } else if (processRunner.commandExists(properties.getTools().getZapPath())) {
                cmd = new ArrayList<>(List.of(properties.getTools().getZapPath(), "-cmd", "-quickurl", url,
                        "-quickout", report.toString()));
                // quick mode ignores most baseline flags; still pass -z options if present
                if (extraArgs != null) {
                    for (int i = 0; i < extraArgs.size(); i++) {
                        if ("-z".equals(extraArgs.get(i)) && i + 1 < extraArgs.size()) {
                            cmd.add("-config");
                            cmd.add(extraArgs.get(i + 1));
                        }
                    }
                }
            } else if (processRunner.commandExists("docker")) {
                cmd = new ArrayList<>(List.of("docker", "run", "--rm", "-v",
                        report.getParent() + ":/zap/wrk:rw",
                        "ghcr.io/zaproxy/zaproxy:stable", "zap-baseline.py", "-t", url,
                        "-J", "/zap/wrk/" + report.getFileName()));
                appendExtras(cmd, extraArgs);
            } else {
                return findings;
            }
            processRunner.run(cmd, 600);
            if (!Files.exists(report) || Files.size(report) == 0) {
                Files.deleteIfExists(report);
                return findings;
            }
            JsonNode root = mapper.readTree(Files.readString(report));
            Files.deleteIfExists(report);
            JsonNode site = root.path("site");
            if (site.isArray()) {
                for (JsonNode s : site) {
                    for (JsonNode alert : s.path("alerts")) {
                        String name = alert.path("name").asText("ZAP alert");
                        String risk = alert.path("riskdesc").asText("Medium");
                        String desc = alert.path("desc").asText(name);
                        String uri = "";
                        if (alert.path("instances").isArray() && !alert.path("instances").isEmpty()) {
                            uri = alert.path("instances").get(0).path("uri").asText(url);
                        }
                        findings.add(new FindingDraft()
                                .setTitle(name)
                                .setDescription(desc.replaceAll("<[^>]+>", " ").trim())
                                .setSeverity(mapRisk(risk))
                                .setCategory(FindingCategory.DAST)
                                .setLocation(uri.isBlank() ? url : uri)
                                .setRemediation(alert.path("solution").asText("Follow OWASP remediation guidance.")
                                        .replaceAll("<[^>]+>", " ").trim())
                                .setEngineUsed("zap")
                                .setRawTool("zap")
                                .setFingerprint("zap|" + name + "|" + uri));
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return findings;
    }

    private static void appendExtras(List<String> cmd, List<String> extraArgs) {
        if (extraArgs == null) return;
        for (String a : extraArgs) {
            if (a != null && !a.isBlank()) cmd.add(a);
        }
    }

    private Severity mapRisk(String risk) {
        String r = risk.toLowerCase(Locale.ROOT);
        if (r.contains("high") || r.contains("critical")) return Severity.HIGH;
        if (r.contains("medium")) return Severity.MEDIUM;
        if (r.contains("low")) return Severity.LOW;
        return Severity.INFO;
    }
}
