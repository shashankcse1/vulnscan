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
import java.util.Locale;

/**
 * Open-source Kubernetes CIS via kube-bench (Wiz-style K8s posture without proprietary sensors).
 */
@Component
public class KubeBenchRunner {

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final ObjectMapper mapper = new ObjectMapper();

    public KubeBenchRunner(ProcessRunner processRunner, VulnScanProperties properties) {
        this.processRunner = processRunner;
        this.properties = properties;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getKubeBenchPath());
    }

    public List<FindingDraft> scanCluster() {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getKubeBenchPath();
        ProcessRunner.ProcessOutcome out = processRunner.run(List.of(
                tool, "--json", "--outputfile", "/dev/stdout"
        ), 240);
        // Some versions write JSON to stdout without --outputfile
        if (out.stdout() == null || out.stdout().isBlank()) {
            out = processRunner.run(List.of(tool, "--json"), 240);
        }
        findings.addAll(parseJson(out.stdout()));
        return findings;
    }

    public List<FindingDraft> parseJson(String json) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) return findings;
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode controls = root.path("Controls");
            if (!controls.isArray()) controls = root.path("controls");
            if (!controls.isArray() && root.isArray()) controls = root;
            if (!controls.isArray()) return findings;
            for (JsonNode ctrl : controls) {
                JsonNode tests = ctrl.path("tests");
                if (!tests.isArray()) continue;
                for (JsonNode test : tests) {
                    JsonNode results = test.path("results");
                    if (!results.isArray()) continue;
                    for (JsonNode r : results) {
                        String status = r.path("status").asText("").toUpperCase(Locale.ROOT);
                        if (!"FAIL".equals(status) && !"WARN".equals(status)) continue;
                        if (findings.size() >= 150) return findings;
                        String id = r.path("test_number").asText(r.path("test_number").asText("CIS"));
                        String desc = r.path("test_desc").asText(r.path("desc").asText(id));
                        Severity sev = "FAIL".equals(status) ? Severity.HIGH : Severity.MEDIUM;
                        findings.add(new FindingDraft()
                                .setTitle("kube-bench " + id + ": " + desc)
                                .setDescription(desc + " [" + status + "]")
                                .setSeverity(sev)
                                .setCategory(FindingCategory.MISCONFIG)
                                .setSubCategory("K8S_CIS_KUBE_BENCH")
                                .setLocation("cluster|" + id)
                                .setComplianceTags("CIS-K8S|KUBE-BENCH|" + id)
                                .setRemediation(r.path("remediation").asText("Remediate CIS control " + id))
                                .setEngineUsed("kube-bench")
                                .setRawTool("kube-bench")
                                .setFingerprint("kube-bench|" + id + "|" + status));
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return findings;
    }
}
