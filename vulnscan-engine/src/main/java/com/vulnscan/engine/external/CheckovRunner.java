package com.vulnscan.engine.external;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.engine.config.VulnScanProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Open-source IaC / CSPM-lite via Checkov (Wiz-style policy findings without proprietary sensors).
 */
@Component
public class CheckovRunner {

    private static final Logger log = LoggerFactory.getLogger(CheckovRunner.class);

    private final ProcessRunner processRunner;
    private final VulnScanProperties properties;
    private final HadolintCatalogSyncService hadolintCatalogSync;
    private final TerrascanCatalogSyncService terrascanCatalogSync;
    private final KicsCatalogSyncService kicsCatalogSync;
    private final ObjectMapper mapper = new ObjectMapper();

    public CheckovRunner(ProcessRunner processRunner,
                         VulnScanProperties properties,
                         HadolintCatalogSyncService hadolintCatalogSync,
                         TerrascanCatalogSyncService terrascanCatalogSync,
                         @Autowired(required = false) KicsCatalogSyncService kicsCatalogSync) {
        this.processRunner = processRunner;
        this.properties = properties;
        this.hadolintCatalogSync = hadolintCatalogSync;
        this.terrascanCatalogSync = terrascanCatalogSync;
        this.kicsCatalogSync = kicsCatalogSync;
    }

    public boolean available() {
        return processRunner.commandExists(properties.getTools().getCheckovPath());
    }

    public List<FindingDraft> scan(Path root) {
        return scan(root, List.of());
    }

    /** Wave 71 — optional extra Checkov CLI args from IaC ruleset resolve. */
    public List<FindingDraft> scan(Path root, List<String> extraArgs) {
        List<FindingDraft> findings = new ArrayList<>();
        if (!available() || root == null || !java.nio.file.Files.isDirectory(root)) return findings;
        String tool = properties.getTools().getCheckovPath();
        List<String> cmd = new ArrayList<>();
        cmd.add(tool);
        cmd.add("-d");
        cmd.add(root.toAbsolutePath().toString());
        cmd.add("-o");
        cmd.add("json");
        cmd.add("--quiet");
        cmd.add("--compact");
        if (extraArgs != null) {
            for (String a : extraArgs) {
                if (a != null && !a.isBlank()) cmd.add(a);
            }
        }
        ProcessRunner.ProcessOutcome out = processRunner.run(cmd, 300);
        if (out.stdout() == null || out.stdout().isBlank()) return findings;
        try {
            JsonNode rootNode = mapper.readTree(out.stdout());
            // Checkov may return a single object or array of framework results
            if (rootNode.isArray()) {
                for (JsonNode fw : rootNode) parseFailed(fw, findings);
            } else {
                parseFailed(rootNode, findings);
            }
        } catch (Exception e) {
            log.warn("Failed to parse Checkov JSON output for {}: {}", root, e.getMessage());
        }
        return findings;
    }

    /** Parse offline Checkov JSON (for tests / imported reports). */
    public List<FindingDraft> parseJson(String json) {
        List<FindingDraft> findings = new ArrayList<>();
        if (json == null || json.isBlank()) return findings;
        try {
            JsonNode rootNode = mapper.readTree(json);
            if (rootNode.isArray()) {
                for (JsonNode fw : rootNode) parseFailed(fw, findings);
            } else {
                parseFailed(rootNode, findings);
            }
        } catch (Exception e) {
            log.warn("Failed to parse Checkov JSON: {}", e.getMessage());
        }
        return findings;
    }

    private void parseFailed(JsonNode fw, List<FindingDraft> findings) {
        JsonNode results = fw.path("results");
        JsonNode failed = results.path("failed_checks");
        if (!failed.isArray()) return;
        for (JsonNode c : failed) {
            if (findings.size() >= 200) break;
            String id = c.path("check_id").asText(c.path("guideline").asText("CKV"));
            String name = c.path("check_name").asText(id);
            String file = c.path("file_path").asText(c.path("file_abs_path").asText(""));
            String resource = c.path("resource").asText("");
            String sev = c.path("severity").asText("MEDIUM");
            String guideline = c.path("guideline").asText("");
            FindingDraft draft = new FindingDraft()
                    .setTitle(id + ": " + name)
                    .setDescription((resource.isBlank() ? "" : resource + " — ") + name)
                    .setSeverity(mapSev(sev))
                    .setCategory(FindingCategory.MISCONFIG)
                    .setSubCategory("IAC_CHECKOV")
                    .setLocation(file + (resource.isBlank() ? "" : "|" + resource))
                    .setComplianceTags("IAC|CHECKOV|CIS|" + id)
                    .setRemediation(guideline.isBlank() ? "Remediate Checkov finding " + id : guideline)
                    .setEngineUsed("checkov")
                    .setRawTool("checkov")
                    .setFingerprint("checkov|" + id + "|" + file + "|" + resource);
            enrichFromHadolintCatalog(draft, id, name, guideline, sev);
            enrichFromTerrascanCatalog(draft, id, name, guideline, sev);
            enrichFromKicsCatalog(draft, id, name, guideline, file, sev);
            findings.add(draft);
        }
    }

    /** Wave 122 — append Hadolint catalog title/severity hints for Dockerfile rules. */
    private void enrichFromHadolintCatalog(FindingDraft draft, String checkId,
                                           String checkName, String guideline, String checkovSev) {
        if (hadolintCatalogSync == null) return;
        String ruleId = hadolintCatalogSync.resolveDockerRuleId(checkId, checkName, guideline);
        if (ruleId == null) return;
        try {
            Map<String, Object> lookup = hadolintCatalogSync.lookup(ruleId, null);
            if (!Boolean.TRUE.equals(lookup.get("found"))) return;
            Object items = lookup.get("items");
            if (!(items instanceof List<?> list) || list.isEmpty() || !(list.get(0) instanceof Map<?, ?> row)) {
                return;
            }
            Object title = row.get("title");
            Object catalogSev = row.get("severity");
            if (title != null && !String.valueOf(title).isBlank()) {
                draft.setDescription(draft.getDescription() + " · Hadolint " + ruleId + ": "
                        + title);
                String rem = draft.getRemediation();
                draft.setRemediation((rem == null || rem.isBlank() ? "" : rem + " · ")
                        + "Hadolint hint: " + title);
            }
            if (catalogSev != null && !String.valueOf(catalogSev).isBlank()) {
                draft.setComplianceTags(draft.getComplianceTags() + "|HADOLINT|" + ruleId
                        + "|SEV=" + catalogSev);
            } else {
                draft.setComplianceTags(draft.getComplianceTags() + "|HADOLINT|" + ruleId);
            }
            if (checkovSev == null || checkovSev.isBlank() || "MEDIUM".equalsIgnoreCase(checkovSev)) {
                draft.setSeverity(mapSev(String.valueOf(catalogSev)));
            }
        } catch (Exception ignored) {
        }
    }

    /** Wave 124 — append Terrascan/tfsec catalog title/severity hints for IaC AWS/K8s rules. */
    private void enrichFromTerrascanCatalog(FindingDraft draft, String checkId,
                                            String checkName, String guideline, String checkovSev) {
        if (terrascanCatalogSync == null) return;
        String haystack = checkId + " " + checkName + " " + guideline;
        String lower = haystack.toLowerCase(Locale.ROOT);
        if (!lower.contains("terraform") && !lower.contains("aws") && !lower.contains("s3")
                && !lower.contains("iam") && !checkId.toUpperCase(Locale.ROOT).startsWith("CKV_AWS_")
                && !checkId.toUpperCase(Locale.ROOT).startsWith("CKV_K8S_")) {
            return;
        }
        String policyId = terrascanCatalogSync.resolvePolicyId(checkId);
        if (policyId == null) policyId = terrascanCatalogSync.resolvePolicyId(checkName);
        if (policyId == null) policyId = terrascanCatalogSync.resolvePolicyId(guideline);
        if (policyId == null) return;
        try {
            Map<String, Object> lookup = terrascanCatalogSync.lookup(policyId, null);
            if (!Boolean.TRUE.equals(lookup.get("found"))) return;
            Object items = lookup.get("items");
            if (!(items instanceof List<?> list) || list.isEmpty() || !(list.get(0) instanceof Map<?, ?> row)) {
                return;
            }
            Object title = row.get("title");
            Object catalogSev = row.get("severity");
            Object tags = row.get("tags");
            if (title != null && !String.valueOf(title).isBlank()) {
                draft.setDescription(draft.getDescription() + " · Terrascan " + policyId + ": "
                        + title);
                String rem = draft.getRemediation();
                draft.setRemediation((rem == null || rem.isBlank() ? "" : rem + " · ")
                        + "Terrascan hint: " + title);
            }
            String tagSuffix = "|TERRASCAN|" + policyId;
            if (catalogSev != null && !String.valueOf(catalogSev).isBlank()) {
                tagSuffix += "|SEV=" + catalogSev;
            }
            if (tags != null && !String.valueOf(tags).isBlank()) {
                tagSuffix += "|" + tags;
            }
            draft.setComplianceTags(draft.getComplianceTags() + tagSuffix);
            if (checkovSev == null || checkovSev.isBlank() || "MEDIUM".equalsIgnoreCase(checkovSev)) {
                draft.setSeverity(mapSev(String.valueOf(catalogSev)));
            }
        } catch (Exception ignored) {
        }
    }

    /** Wave 125 — append KICS catalog title/severity hints for IaC queries. */
    private void enrichFromKicsCatalog(FindingDraft draft, String checkId,
                                       String checkName, String guideline, String filePath,
                                       String checkovSev) {
        if (kicsCatalogSync == null) return;
        String queryId = kicsCatalogSync.resolveQueryId(checkId, checkName, guideline);
        if (queryId == null) return;
        String platform = kicsCatalogSync.resolvePlatform(checkId, filePath);
        try {
            Map<String, Object> lookup = kicsCatalogSync.lookup(queryId, platform);
            if (!Boolean.TRUE.equals(lookup.get("found"))) return;
            Object items = lookup.get("items");
            if (!(items instanceof List<?> list) || list.isEmpty() || !(list.get(0) instanceof Map<?, ?> row)) {
                return;
            }
            Object title = row.get("title");
            Object catalogSev = row.get("severity");
            Object category = row.get("category");
            if (title != null && !String.valueOf(title).isBlank()) {
                draft.setDescription(draft.getDescription() + " · KICS " + queryId + ": "
                        + title);
                String rem = draft.getRemediation();
                draft.setRemediation((rem == null || rem.isBlank() ? "" : rem + " · ")
                        + "KICS hint: " + title);
            }
            String tagSuffix = "|KICS|" + queryId + "|PLATFORM=" + platform;
            if (category != null && !String.valueOf(category).isBlank()) {
                tagSuffix += "|CAT=" + category;
            }
            if (catalogSev != null && !String.valueOf(catalogSev).isBlank()) {
                tagSuffix += "|SEV=" + catalogSev;
            }
            draft.setComplianceTags(draft.getComplianceTags() + tagSuffix);
            if (checkovSev == null || checkovSev.isBlank() || "MEDIUM".equalsIgnoreCase(checkovSev)) {
                if (catalogSev != null && !String.valueOf(catalogSev).isBlank()) {
                    draft.setSeverity(mapSev(String.valueOf(catalogSev)));
                }
            }
        } catch (Exception ignored) {
        }
    }

    private static Severity mapSev(String s) {
        return switch (s == null ? "" : s.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH", "ERROR" -> Severity.HIGH;
            case "LOW", "INFO" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
