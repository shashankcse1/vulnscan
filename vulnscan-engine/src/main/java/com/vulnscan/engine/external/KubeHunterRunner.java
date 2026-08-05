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
 * Open-source Kubernetes attack-surface probe via kube-hunter (optional; noisy).
 * Wave 118: optional catalog enrichment + {@code --active} from options.kubeHunterActive.
 */
@Component
public class KubeHunterRunner {

    private static final Logger log = LoggerFactory.getLogger(KubeHunterRunner.class);

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final KubeHunterCatalogSyncService catalogSync;
    private final ObjectMapper mapper = new ObjectMapper();

    public KubeHunterRunner(ProcessRunner processRunner,
                            VulnScanProperties properties,
                            KubeHunterCatalogSyncService catalogSync) {
        this.processRunner = processRunner;
        this.properties = properties;
        this.catalogSync = catalogSync;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getKubeHunterPath());
    }

    public List<FindingDraft> scanRemote() {
        return scanRemote(false);
    }

    /** @param active when true, passes {@code --active} (noisy active hunters). */
    public List<FindingDraft> scanRemote(boolean active) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available()) return findings;
        String tool = properties.getTools().getKubeHunterPath();
        List<String> primary = new ArrayList<>();
        primary.add(tool);
        if (active) primary.add("--active");
        primary.add("--remote");
        primary.add("--report");
        primary.add("json");
        primary.add("--dispatch");
        primary.add("json");
        ProcessRunner.ProcessOutcome out = processRunner.run(primary, 300);
        findings.addAll(parseJson(out.stdout()));
        if (findings.isEmpty()) {
            List<String> fallback = new ArrayList<>();
            fallback.add(tool);
            if (active) fallback.add("--active");
            fallback.add("--report");
            fallback.add("json");
            out = processRunner.run(fallback, 300);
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
                String catalogNote = "";
                try {
                    Map<String, Object> lookup = catalogSync.lookup(vid, cat.isBlank() ? null : cat);
                    if (Boolean.TRUE.equals(lookup.get("found"))) {
                        @SuppressWarnings("unchecked")
                        List<Map<String, Object>> items = (List<Map<String, Object>>) lookup.get("items");
                        if (items != null && !items.isEmpty()) {
                            Map<String, Object> hit = items.get(0);
                            if (hit.get("severity") != null && !String.valueOf(hit.get("severity")).isBlank()) {
                                sev = String.valueOf(hit.get("severity"));
                            }
                            if (hit.get("title") != null && !String.valueOf(hit.get("title")).isBlank()
                                    && (desc == null || desc.isBlank() || desc.equals(vid))) {
                                desc = String.valueOf(hit.get("title"));
                            }
                            catalogNote = " [catalog:" + vid + "]";
                        }
                    }
                } catch (Exception enrichEx) {
                    log.debug("kube-hunter catalog enrich skipped for {}: {}", vid, enrichEx.getMessage());
                }
                findings.add(new FindingDraft()
                        .setTitle("kube-hunter " + vid + ": " + (desc.length() > 80 ? desc.substring(0, 80) + "…" : desc))
                        .setDescription(desc + (cat.isBlank() ? "" : " [" + cat + "]") + catalogNote)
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
            case "LOW", "INFO" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
