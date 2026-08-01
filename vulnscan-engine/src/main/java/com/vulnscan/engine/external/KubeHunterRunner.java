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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Open-source Kubernetes attack-surface probe via kube-hunter (optional; noisy).
 */
@Component
public class KubeHunterRunner {

    private static final Logger log = LoggerFactory.getLogger(KubeHunterRunner.class);

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public KubeHunterRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getKubeHunterPath());
    }

    public List<FindingDraft> scanRemote() {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getKubeHunterPath();
        // remote mode against current kubeconfig context — never invents network attacks without tool
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                tool, "--remote", "--report", "json", "--dispatch", "json"
        ), 300);
        findings.addAll(parseJson(out.stdout()));
        if (findings.isEmpty()) {
            out = processRunner.run(List.of(tool, "--report", "json"), 300);
            findings.addAll(parseJson(out.stdout()));
        }
        return findings;
    }

    public List<FindingDraft> parseJson(String json) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) return findings;
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode vulns = root.path("vulnerabilities");
            if (!vulns.isArray()) vulns = root.path("Vulnerabilities");
            if (!vulns.isArray()) return findings;
            for (JsonNode v : vulns) {
                if (findings.size() >= 100) break;
                String vid = v.path("vid").asText(v.path("id").asText("KH"));
                String desc = v.path("description").asText(v.path("vulnerability").asText(vid));
                String cat = v.path("category").asText("");
                String sev = v.path("severity").asText("medium");
                findings.add(new FindingDraft()
                        .setTitle("kube-hunter " + vid + ": " + (desc.length() > 80 ? desc.substring(0, 80) + "…" : desc))
                        .setDescription(desc + (cat.isBlank() ? "" : " [" + cat + "]"))
                        .setSeverity(mapSev(sev))
                        .setCategory(FindingCategory.MISCONFIG)
                        .setSubCategory("K8S_KUBE_HUNTER")
                        .setLocation("cluster|" + vid)
                        .setComplianceTags("K8S|KUBE-HUNTER|" + vid)
                        .setRemediation("Review kube-hunter finding " + vid + " and harden cluster exposure.")
                        .setEngineUsed("kube-hunter")
                        .setRawTool("kube-hunter")
                        .setFingerprint("kube-hunter|" + vid));
            }
        } catch (Exception e) {
            log.warn("Failed to parse kube-hunter JSON output: {}", e.getMessage());
        }
        return findings;
    }

    private static Severity mapSev(String s) {
        return switch (s == null ? "" : s.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "HIGH" -> Severity.HIGH;
            case "LOW" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
