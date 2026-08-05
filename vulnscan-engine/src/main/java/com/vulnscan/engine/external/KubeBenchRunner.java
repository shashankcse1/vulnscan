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
import java.util.Map;

/**
 * Open-source Kubernetes CIS via kube-bench (Wiz-style K8s posture without proprietary sensors).
 */
@Component
public class KubeBenchRunner {

    private static final Logger log = LoggerFactory.getLogger(KubeBenchRunner.class);

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final KubescapeCatalogSyncService kubescapeCatalogSync;
    private final ObjectMapper mapper = new ObjectMapper();

    public KubeBenchRunner(ProcessRunner processRunner,
                           VulnScanProperties properties,
                           KubescapeCatalogSyncService kubescapeCatalogSync) {
        this.processRunner = processRunner;
        this.properties = properties;
        this.kubescapeCatalogSync = kubescapeCatalogSync;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getKubeBenchPath());
    }

    public List<FindingDraft> scanCluster() {
        return scanCluster(null);
    }

    /** Wave 113 — optional {@code benchmark} maps to kube-bench {@code --benchmark}. */
    public List<FindingDraft> scanCluster(String benchmark) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getKubeBenchPath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        cmd.add("--json");
        cmd.add("--outputfile");
        cmd.add("/dev/stdout");
        if (benchmark != null && !benchmark.isBlank()) {
            cmd.add("--benchmark");
            cmd.add(benchmark.trim());
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 240);
        // Some versions write JSON to stdout without --outputfile
        if (out.stdout() == null || out.stdout().isBlank()) {
            List<String> fallback = new ArrayList<>();
            fallback.add(tool);
            fallback.add("--json");
            if (benchmark != null && !benchmark.isBlank()) {
                fallback.add("--benchmark");
                fallback.add(benchmark.trim());
            }
            out = processRunner.run(fallback, 240);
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
                        String catalogNote = enrichFromKubescapeCatalog(id + " " + desc, sev);
                        if (catalogNote != null && catalogNote.contains("severity=")) {
                            sev = mapCatalogSev(catalogNote);
                        }
                        findings.add(new FindingDraft()
                                .setTitle("kube-bench " + id + ": " + desc)
                                .setDescription(desc + " [" + status + "]" + catalogNote)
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

    /** Wave 126 — optional Kubescape catalog enrichment for overlapping K8s posture controls. */
    private String enrichFromKubescapeCatalog(String text, Severity defaultSev) {
        if (kubescapeCatalogSync == null) return "";
        try {
            String controlId = KubescapeCatalogSyncService.resolveControlId(text);
            if (controlId == null) return "";
            Map<String, Object> lookup = kubescapeCatalogSync.lookup(controlId, null);
            if (!Boolean.TRUE.equals(lookup.get("found"))) return "";
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> items = (List<Map<String, Object>>) lookup.get("items");
            if (items == null || items.isEmpty()) return "";
            Map<String, Object> hit = items.get(0);
            StringBuilder note = new StringBuilder(" [kubescape:").append(controlId);
            if (hit.get("title") != null) note.append("|").append(hit.get("title"));
            if (hit.get("severity") != null) note.append("|severity=").append(hit.get("severity"));
            note.append("]");
            return note.toString();
        } catch (Exception ex) {
            log.debug("Kubescape catalog enrich skipped: {}", ex.getMessage());
            return "";
        }
    }

    private static Severity mapCatalogSev(String catalogNote) {
        int idx = catalogNote.indexOf("severity=");
        if (idx < 0) return Severity.HIGH;
        String raw = catalogNote.substring(idx + "severity=".length()).split("[\\]|\\s]")[0].toUpperCase(Locale.ROOT);
        return switch (raw) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW", "INFO" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
