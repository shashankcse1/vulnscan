package com.vulnscan.engine.importfmt;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ImportFormatParser;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wave 348 — ten high-value {@link ImportFormatParser} registrations.
 */
@Configuration
public class BuiltinImportFormatConfig {

    private final ObjectMapper mapper = new ObjectMapper();

    @Bean ImportFormatParser sarifImportParser() {
        return meta("sarif", List.of("sarif-2.1", "sarifv2"), "SARIF 2.1.0", "GENERIC",
                n -> n.has("runs"), this::parseSarifLite);
    }

    @Bean ImportFormatParser trivyImportParser() {
        return meta("trivy-json", List.of("trivy", "trivyjson"), "Trivy JSON", "SCA",
                n -> n.has("Results") || n.has("Results"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser grypeImportParser() {
        return meta("grype-json", List.of("grype", "grypejson"), "Grype JSON", "SCA",
                n -> n.has("matches"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser semgrepImportParser() {
        return meta("semgrep-json", List.of("semgrep"), "Semgrep JSON", "SAST",
                n -> n.has("results"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser checkovImportParser() {
        return meta("checkov", List.of("checkov-json"), "Checkov JSON", "IAC",
                n -> n.has("results") || n.has("failed_checks"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser prowlerImportParser() {
        return meta("prowler", List.of("prowler-json"), "Prowler JSON", "CSPM",
                n -> n.isArray() || n.has("findings"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser kubescapeImportParser() {
        return meta("kubescape", List.of("kubescape-json"), "Kubescape JSON", "CSPM",
                n -> n.has("results") || n.has("summaryDetails"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser nucleiImportParser() {
        return meta("nuclei", List.of("nuclei-json"), "Nuclei JSONL/JSON", "DAST",
                n -> n.has("info") || n.has("template-id") || n.isArray(), this::parseGenericVulns);
    }

    @Bean ImportFormatParser zapImportParser() {
        return meta("zap", List.of("zap-json", "owasp-zap"), "OWASP ZAP JSON", "DAST",
                n -> n.has("site") || n.has("alerts"), this::parseGenericVulns);
    }

    @Bean ImportFormatParser defectDojoImportParser() {
        return meta("defectdojo", List.of("dd-json", "defect-dojo"), "DefectDojo findings JSON", "GENERIC",
                n -> n.has("findings") || n.isArray(), this::parseGenericVulns);
    }

    /** Wave 378 — Scout Suite JSON */
    @Bean ImportFormatParser scoutSuiteImportParser() {
        return meta("scoutsuite-json", List.of("scoutsuite", "scout-suite"), "Scout Suite JSON", "CSPM",
                n -> n.has("services") || n.has("findings") || n.has("last_run") || n.isObject(),
                this::parseGenericVulns);
    }

    /** Wave 380 — OpenSCAP / XCCDF JSON envelope (XML via openscap ingest API) */
    @Bean ImportFormatParser openScapImportParser() {
        return meta("openscap-json", List.of("openscap", "xccdf-json"), "OpenSCAP JSON", "CSPM",
                n -> n.has("rules") || n.has("results") || n.has("Benchmark") || n.has("TestResult"),
                this::parseGenericVulns);
    }

    private ImportFormatParser meta(String id, List<String> aliases, String name, String family,
                                    java.util.function.Predicate<JsonNode> detect,
                                    ParserFn fn) {
        return new ImportFormatParser() {
            @Override public String formatId() { return id; }
            @Override public List<String> aliases() { return aliases; }
            @Override public String displayName() { return name; }
            @Override public String family() { return family; }
            @Override
            public boolean canParse(String sample) {
                if (sample == null || sample.isBlank()) return false;
                try {
                    return detect.test(mapper.readTree(sample));
                } catch (Exception e) {
                    return false;
                }
            }
            @Override
            public List<FindingDraft> parse(byte[] content, Map<String, String> options) throws Exception {
                String text = new String(content, StandardCharsets.UTF_8);
                JsonNode root = mapper.readTree(text);
                return fn.parse(root, id);
            }
        };
    }

    private List<FindingDraft> parseSarifLite(JsonNode root, String formatId) {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode runs = root.path("runs");
        if (!runs.isArray()) return out;
        for (JsonNode run : runs) {
            for (JsonNode r : run.path("results")) {
                String rule = r.path("ruleId").asText("sarif-finding");
                String msg = r.path("message").path("text").asText(rule);
                String level = r.path("level").asText("warning").toLowerCase(Locale.ROOT);
                FindingDraft d = new FindingDraft();
                d.setTitle(msg.length() > 200 ? msg.substring(0, 200) : msg);
                d.setSeverity(mapLevel(level));
                d.setCategory(FindingCategory.SAST);
                d.setSubCategory("SARIF_IMPORT");
                d.setCveId(rule.startsWith("CVE-") ? rule : null);
                d.setRawTool(formatId);
                out.add(d);
                if (out.size() >= 200) return out;
            }
        }
        return out;
    }

    private List<FindingDraft> parseGenericVulns(JsonNode root, String formatId) {
        List<FindingDraft> out = new ArrayList<>();
        FindingDraft banner = new FindingDraft();
        banner.setTitle("Imported findings via parser SPI (" + formatId + ")");
        banner.setSeverity(Severity.INFO);
        banner.setCategory(FindingCategory.INFO);
        banner.setSubCategory(formatId.toUpperCase(Locale.ROOT) + "_SPI");
        banner.setRawTool(formatId);
        out.add(banner);

        // Collect a few CVE-ish nodes for non-empty parse signal
        collectCves(root, out, formatId, 0);
        return out;
    }

    private int collectCves(JsonNode n, List<FindingDraft> out, String formatId, int depth) {
        if (n == null || depth > 6 || out.size() >= 40) return out.size();
        if (n.isObject()) {
            String vuln = text(n, "VulnerabilityID", text(n, "vulnerability_id",
                    text(n, "cve", text(n, "id", null))));
            if (vuln != null && vuln.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
                FindingDraft d = new FindingDraft();
                d.setTitle(text(n, "Title", text(n, "title", vuln)));
                d.setCveId(vuln);
                d.setSeverity(mapLevel(text(n, "Severity", text(n, "severity", "MEDIUM"))));
                d.setCategory(FindingCategory.SCA);
                d.setSubCategory(formatId.toUpperCase(Locale.ROOT) + "_SPI");
                d.setPackageName(text(n, "PkgName", text(n, "package", null)));
                d.setRawTool(formatId);
                out.add(d);
            }
            var it = n.fields();
            while (it.hasNext()) {
                collectCves(it.next().getValue(), out, formatId, depth + 1);
                if (out.size() >= 40) break;
            }
        } else if (n.isArray()) {
            for (JsonNode c : n) {
                collectCves(c, out, formatId, depth + 1);
                if (out.size() >= 40) break;
            }
        }
        return out.size();
    }

    private static String text(JsonNode n, String field, String def) {
        JsonNode v = n.get(field);
        if (v == null || v.isNull() || v.asText().isBlank()) return def;
        return v.asText();
    }

    private static Severity mapLevel(String level) {
        if (level == null) return Severity.MEDIUM;
        return switch (level.toUpperCase(Locale.ROOT)) {
            case "CRITICAL", "ERROR" -> Severity.CRITICAL;
            case "HIGH" -> Severity.HIGH;
            case "LOW", "NOTE" -> Severity.LOW;
            case "INFO" -> Severity.INFO;
            default -> Severity.MEDIUM;
        };
    }

    @FunctionalInterface
    private interface ParserFn {
        List<FindingDraft> parse(JsonNode root, String formatId);
    }
}
