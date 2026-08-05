package com.vulnscan.engine.ci;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.engine.policy.OpaGateService;
import com.vulnscan.engine.policy.QualityGateEvaluator;
import com.vulnscan.engine.policy.QualityGatePolicyLoader;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 44 — SARIF with gate/OPA annotations for Code Scanning / PR review UX.
 */
@Service
public class GateSarifService {

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final QualityGateEvaluator qualityGateEvaluator;
    private final QualityGatePolicyLoader qualityGatePolicyLoader;
    private final OpaGateService opaGateService;
    private final ObjectMapper mapper = new ObjectMapper();

    public GateSarifService(ScanJobRepository scanJobRepository,
                            FindingRepository findingRepository,
                            QualityGateEvaluator qualityGateEvaluator,
                            QualityGatePolicyLoader qualityGatePolicyLoader,
                            OpaGateService opaGateService) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.qualityGateEvaluator = qualityGateEvaluator;
        this.qualityGatePolicyLoader = qualityGatePolicyLoader;
        this.opaGateService = opaGateService;
    }

    public Map<String, Object> gateSarif(UUID scanId, String policyName) {
        ScanJobEntity job = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        List<FindingEntity> findings = findingRepository.findByScanJobId(scanId);
        String policy = policyName == null || policyName.isBlank() ? "release" : policyName.trim();
        var loaded = qualityGatePolicyLoader.loadByName(policy);
        var gate = qualityGateEvaluator.evaluate(findings, loaded.options());
        Map<String, Object> opa = opaGateService.evaluate(findings, policy);
        boolean passed = gate.passed() && Boolean.TRUE.equals(opa.get("passed"));

        try {
            ObjectNode root = mapper.createObjectNode();
            root.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
            root.put("version", "2.1.0");
            ArrayNode runs = root.putArray("runs");
            ObjectNode run = runs.addObject();
            ObjectNode tool = run.putObject("tool").putObject("driver");
            tool.put("name", "vulnscan-gate");
            tool.put("version", "0.1.0");
            tool.put("informationUri", "https://github.com/vulnscan/vulnscan");

            ArrayNode rules = tool.putArray("rules");
            ObjectNode gateRule = rules.addObject();
            gateRule.put("id", "vulnscan.gate." + policy);
            gateRule.put("name", "VulnScan quality gate");
            gateRule.putObject("shortDescription").put("text", "OPA + YAML quality gate: " + policy);
            gateRule.putObject("fullDescription").put("text",
                    "Aggregated gate result for policy " + policy);

            ArrayNode results = run.putArray("results");
            // Gate annotation result
            ObjectNode gateResult = results.addObject();
            gateResult.put("ruleId", "vulnscan.gate." + policy);
            gateResult.put("level", passed ? "note" : "error");
            StringBuilder msg = new StringBuilder(passed ? "Gate PASSED" : "Gate FAILED");
            msg.append(" (policy=").append(policy).append(")");
            Object gv = gate.violations();
            Object ov = opa.get("violations");
            if (gv instanceof List<?> gl && !gl.isEmpty()) {
                msg.append(" YAML: ").append(gl);
            }
            if (ov instanceof List<?> ol && !ol.isEmpty()) {
                msg.append(" OPA: ").append(ol);
            }
            gateResult.putObject("message").put("text", msg.toString());
            ArrayNode props = gateResult.putObject("properties").putArray("tags");
            props.add("gate");
            props.add(passed ? "pass" : "fail");
            props.add(policy);

            int annotated = 0;
            for (FindingEntity f : findings) {
                if (annotated >= 100) break;
                if (f.getSeverity() == null) continue;
                String sev = f.getSeverity().name();
                if (!"CRITICAL".equals(sev) && !"HIGH".equals(sev) && !"MEDIUM".equals(sev)) continue;
                ObjectNode r = results.addObject();
                r.put("ruleId", f.getCategory() == null ? "FINDING" : f.getCategory().name());
                r.put("level", mapLevel(sev));
                r.putObject("message").put("text",
                        (f.getTitle() == null ? f.getFingerprint() : f.getTitle())
                                + " [gate:" + policy + "]");
                if (f.getLocation() != null && !f.getLocation().isBlank()) {
                    ArrayNode locs = r.putArray("locations");
                    ObjectNode loc = locs.addObject().putObject("physicalLocation");
                    String[] parts = f.getLocation().split(":");
                    loc.putObject("artifactLocation").put("uri", parts[0]);
                    if (parts.length > 1) {
                        try {
                            loc.putObject("region").put("startLine",
                                    Integer.parseInt(parts[1].replaceAll("\\D.*", "")));
                        } catch (Exception ignored) {
                        }
                    }
                }
                ObjectNode p = r.putObject("properties");
                p.put("gatePolicy", policy);
                p.put("gatePassed", passed);
                if (f.getFingerprint() != null) p.put("fingerprint", f.getFingerprint());
                ArrayNode euTags = p.putArray("euArticleTags");
                for (String tag : euArticleTagsFor(f)) {
                    euTags.add(tag);
                }
                annotated++;
            }

            Map<String, Object> out = new LinkedHashMap<>();
            out.put("scanId", scanId.toString());
            out.put("policy", policy);
            out.put("passed", passed);
            out.put("annotatedFindings", annotated);
            out.put("sarif", mapper.readValue(mapper.writeValueAsString(root), Map.class));
            out.put("wave", 310);
            out.put("cue", "Gate SARIF with policy + EU article annotations — upload to Code Scanning / CI artifacts");
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to build gate SARIF: " + e.getMessage(), e);
        }
    }

    /** Wave 310 — heuristic CRA/NIS2/DORA tags for gate SARIF properties (parity with SARIF merge board). */
    static List<String> euArticleTagsFor(FindingEntity f) {
        java.util.LinkedHashSet<String> tags = new java.util.LinkedHashSet<>();
        String hay = ((f.getCveId() == null ? "" : f.getCveId()) + " "
                + (f.getTitle() == null ? "" : f.getTitle()) + " "
                + (f.getLocation() == null ? "" : f.getLocation()) + " "
                + (f.getCategory() == null ? "" : f.getCategory().name())).toLowerCase(Locale.ROOT);
        if (f.getCveId() != null || hay.contains("cve") || hay.contains("sca") || hay.contains("vuln")) {
            tags.add("CRA-Art20");
        }
        if (hay.contains("secret") || hay.contains("aws-key") || hay.contains("gitleaks") || hay.contains("credential")) {
            tags.add("CRA-Art13");
            tags.add("NIS2-Art21");
        }
        if (hay.contains("iac") || hay.contains(".tf") || hay.contains("misconfig") || hay.contains("ckv_")) {
            tags.add("CRA-Art13");
        }
        if (hay.contains("k8s") || hay.contains("rbac") || hay.contains("pod")) {
            tags.add("NIS2-Art21");
        }
        if (tags.isEmpty()) {
            tags.add("CRA-Art20");
        }
        return new ArrayList<>(tags);
    }

    private static String mapLevel(String severity) {
        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM" -> "warning";
            default -> "note";
        };
    }
}
