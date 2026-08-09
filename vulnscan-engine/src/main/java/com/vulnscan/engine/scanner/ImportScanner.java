package com.vulnscan.engine.scanner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.spi.FindingDraft;
import com.vulnscan.core.spi.ImportFormatParser;
import com.vulnscan.core.spi.ScanRequest;
import com.vulnscan.core.spi.ScanResult;
import com.vulnscan.core.spi.VulnerabilityScanner;
import com.vulnscan.engine.external.CheckovRunner;
import com.vulnscan.engine.external.GrypeRunner;
import com.vulnscan.engine.external.KubeBenchRunner;
import com.vulnscan.engine.external.KubeHunterRunner;
import com.vulnscan.engine.external.KubescapeCatalogSyncService;
import com.vulnscan.engine.external.ProwlerRunner;
import com.vulnscan.engine.external.TrivyJsonParser;
import com.vulnscan.engine.importfmt.ImportParserRegistry;
import com.vulnscan.engine.runtime.RuntimeIngestService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import javax.xml.parsers.DocumentBuilderFactory;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

@Component
public class ImportScanner implements VulnerabilityScanner {

    private final ObjectMapper mapper = new ObjectMapper();
    private final TrivyJsonParser trivyJsonParser;
    private final GrypeRunner grypeRunner;
    private final CheckovRunner checkovRunner;
    private final ProwlerRunner prowlerRunner;
    private final KubeBenchRunner kubeBenchRunner;
    private final KubeHunterRunner kubeHunterRunner;
    private final KubescapeCatalogSyncService kubescapeCatalogSync;
    private final RuntimeIngestService runtimeIngestService;
    private final ObjectProvider<ImportParserRegistry> parserRegistryProvider;

    public ImportScanner(TrivyJsonParser trivyJsonParser,
                         GrypeRunner grypeRunner,
                         CheckovRunner checkovRunner,
                         ProwlerRunner prowlerRunner,
                         KubeBenchRunner kubeBenchRunner,
                         KubeHunterRunner kubeHunterRunner,
                         KubescapeCatalogSyncService kubescapeCatalogSync,
                         RuntimeIngestService runtimeIngestService,
                         ObjectProvider<ImportParserRegistry> parserRegistryProvider) {
        this.trivyJsonParser = trivyJsonParser;
        this.grypeRunner = grypeRunner;
        this.checkovRunner = checkovRunner;
        this.prowlerRunner = prowlerRunner;
        this.kubeBenchRunner = kubeBenchRunner;
        this.kubeHunterRunner = kubeHunterRunner;
        this.kubescapeCatalogSync = kubescapeCatalogSync;
        this.runtimeIngestService = runtimeIngestService;
        this.parserRegistryProvider = parserRegistryProvider;
    }

    @Override
    public ScanTargetType supports() { return ScanTargetType.IMPORT; }

    @Override
    public String name() { return "builtin-import"; }

    @Override
    public boolean isAvailable() { return true; }

    @Override
    public ScanResult scan(ScanRequest request) {
        List<FindingDraft> findings = new ArrayList<>();
        try {
            Path path = Path.of(request.target());
            byte[] bytes = Files.readAllBytes(path);
            String json = new String(bytes, StandardCharsets.UTF_8);
            String format = request.option("format", detect(json)).toLowerCase(Locale.ROOT);
            boolean useSpi = Boolean.parseBoolean(request.option("useSpi", "false"));
            ImportParserRegistry registry = parserRegistryProvider.getIfAvailable();
            if (useSpi && registry != null) {
                ImportFormatParser spi = registry.resolve(format);
                if (spi != null) {
                    findings.addAll(spi.parse(bytes, Map.of("format", format)));
                    findings.add(0, new FindingDraft()
                            .setTitle("Imported " + Math.max(0, findings.size()) + " findings via SPI (" + format + ")")
                            .setSeverity(Severity.INFO)
                            .setCategory(FindingCategory.INFO)
                            .setLocation(request.target())
                            .setEngineUsed("import-spi:" + format)
                            .setRawTool("import-parser-spi"));
                    return ScanResult.of(findings, "import-parser-spi");
                }
            }
            findings.addAll(switch (format) {
                case "sarif" -> parseSarif(json);
                case "trivy-json", "trivy" -> trivyJsonParser.parseImageOrFsReport(json, "import:trivy");
                case "grype-json", "grype" -> grypeRunner.parseJson(json);
                case "checkov", "checkov-json" -> checkovRunner.parseJson(json);
                case "prowler", "prowler-json" -> prowlerRunner.parseJson(json);
                case "kube-bench", "kube-bench-json" -> kubeBenchRunner.parseJson(json);
                case "kube-hunter", "kube-hunter-json" -> kubeHunterRunner.parseJson(json);
                case "semgrep-json", "semgrep" -> parseSemgrep(json);
                case "falco", "falco-json" -> ingestFalcoAsFindings(json);
                case "kubescape", "kubescape-json" -> parseKubescape(json);
                case "zap", "zap-json" -> parseZapJson(json);
                case "openvas", "openvas-json", "greenbone", "greenbone-json" -> parseOpenvasJson(json);
                case "openvas-xml", "greenbone-xml" -> parseOpenvasXml(json);
                case "faraday", "faraday-json" -> parseFaraday(json);
                case "sonar", "sonarqube", "sonar-json" -> parseSonar(json);
                case "defectdojo", "defectdojo-json", "dd-findings" -> parseDefectDojo(json);
                case "nuclei", "nuclei-json" -> parseNuclei(json);
                default -> parseSarif(json).isEmpty()
                        ? (grypeRunner.parseJson(json).isEmpty()
                        ? trivyJsonParser.parseImageOrFsReport(json, "import:auto")
                        : grypeRunner.parseJson(json))
                        : parseSarif(json);
            });
            findings.add(0, new FindingDraft()
                    .setTitle("Imported " + Math.max(0, findings.size()) + " findings from " + format)
                    .setSeverity(Severity.INFO)
                    .setCategory(FindingCategory.INFO)
                    .setLocation(request.target())
                    .setEngineUsed("import:" + format)
                    .setRawTool("builtin-import"));
        } catch (Exception e) {
            findings.add(new FindingDraft()
                    .setTitle("Import failed")
                    .setDescription(e.getMessage())
                    .setSeverity(Severity.HIGH)
                    .setCategory(FindingCategory.INFO)
                    .setEngineUsed("builtin-import")
                    .setRawTool("builtin-import"));
        }
        return ScanResult.of(findings, "builtin-import");
    }

    private List<FindingDraft> ingestFalcoAsFindings(String json) throws Exception {
        Object body = mapper.readValue(json, Object.class);
        Map<String, Object> res = runtimeIngestService.ingestFalco(body);
        List<FindingDraft> out = new ArrayList<>();
        out.add(new FindingDraft()
                .setTitle("Falco events ingested: " + res.get("ingested"))
                .setDescription("criticalOrHigh=" + res.get("criticalOrHigh")
                        + " correlatedHosts=" + res.get("correlatedHosts"))
                .setSeverity(Severity.INFO)
                .setCategory(FindingCategory.INFO)
                .setSubCategory("RUNTIME_FALCO_IMPORT")
                .setEngineUsed("import:falco")
                .setRawTool("falco")
                .setFingerprint("import|falco|" + res.get("ingested")));
        for (Map<String, Object> cue : runtimeIngestService.issueCues(30)) {
            out.add(new FindingDraft()
                    .setTitle(String.valueOf(cue.get("title")))
                    .setSeverity("CRITICAL".equals(cue.get("severity")) ? Severity.CRITICAL : Severity.HIGH)
                    .setCategory(FindingCategory.AGENT_GAP)
                    .setSubCategory("FALCO_ALERT")
                    .setLocation(String.valueOf(cue.getOrDefault("assetId", "falco")))
                    .setComplianceTags("RUNTIME|FALCO")
                    .setEngineUsed("import:falco")
                    .setRawTool("falco")
                    .setFingerprint("import|falco-cue|" + cue.get("title")));
        }
        return out;
    }

    private List<FindingDraft> parseSemgrep(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode results = root.path("results");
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
                    .setSeverity(mapSemgrep(sev))
                    .setCategory(FindingCategory.SAST)
                    .setLocation(path + (line > 0 ? ":" + line : ""))
                    .setEngineUsed("import:semgrep")
                    .setRawTool("semgrep")
                    .setFingerprint("semgrep|" + check + "|" + path + "|" + line));
        }
        return findings;
    }

    private String detect(String json) {
        String lower = json.toLowerCase(Locale.ROOT);
        if (json.contains("\"$schema\"") && lower.contains("sarif")) return "sarif";
        if (json.contains("\"Results\"") && json.contains("VulnerabilityID")) return "trivy-json";
        if (lower.contains("\"matches\"") && lower.contains("\"vulnerability\"")) return "grype-json";
        if (lower.contains("failed_checks") || lower.contains("check_id\":\"ckv")) return "checkov";
        if ((lower.contains("checkid") && lower.contains("prowler")) || lower.contains("\"statusextended\"")) return "prowler";
        if (lower.contains("\"controls\"") && lower.contains("test_number")) return "kube-bench";
        if (lower.contains("vulnerabilities") && (lower.contains("\"vid\"") || lower.contains("hunter"))) return "kube-hunter";
        if (lower.contains("\"results\"") && lower.contains("check_id") && lower.contains("extra")) return "semgrep-json";
        if (lower.contains("\"rule\"") && (lower.contains("falco") || lower.contains("priority"))) return "falco";
        if (lower.contains("kubescape") || (lower.contains("\"controlid\"") && lower.contains("resourceid"))) {
            return "kubescape";
        }
        if (lower.contains("\"site\"") && lower.contains("\"alerts\"") && lower.contains("riskcode")) return "zap";
        if (lower.contains("<report") && (lower.contains("<nvt") || lower.contains("openvas") || lower.contains("greenbone"))) {
            return "openvas-xml";
        }
        if (lower.contains("\"nvt\"") || lower.contains("\"oids\"") || lower.contains("openvas")) return "openvas";
        if (lower.contains("\"type\":\"vulnerability\"") && (lower.contains("\"owner\"") || lower.contains("faraday"))) {
            return "faraday";
        }
        if (lower.contains("\"vulns\"") && (lower.contains("\"target\"") || lower.contains("\"hostnames\""))) {
            return "faraday";
        }
        if ((lower.contains("\"component\"") && lower.contains("\"rule\"") && lower.contains("\"effort"))
                || (lower.contains("\"sonarqube\"") || lower.contains("\"sonar.issue\""))) {
            return "sonar";
        }
        if (lower.contains("\"issues\"") && lower.contains("\"rule\"") && lower.contains("\"severity")
                && (lower.contains("\"component\"") || lower.contains("\"project\""))) {
            return "sonar";
        }
        if (lower.contains("\"test\"") && lower.contains("\"active\"") && lower.contains("\"verified\"")
                && (lower.contains("defectdojo") || lower.contains("\"numerical_severity\"")
                || lower.contains("\"file_path\""))) {
            return "defectdojo";
        }
        if (lower.contains("\"findings\"") && lower.contains("\"numerical_severity\"")) return "defectdojo";
        if (lower.contains("\"template-id\"") || lower.contains("\"templateid\"")
                || (lower.contains("\"matcher-name\"") && lower.contains("\"host\""))) {
            return "nuclei";
        }
        return "sarif";
    }

    /** Kubescape JSON (control failures) — OSS KSPM import parity. */
    private List<FindingDraft> parseKubescape(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode results = root.path("results");
        if (results.isArray()) {
            for (JsonNode res : results) {
                String resource = res.path("resourceID").asText(res.path("name").asText("resource"));
                JsonNode controls = res.path("controls");
                if (!controls.isArray()) continue;
                for (JsonNode c : controls) {
                    String status = c.path("status").path("status").asText(c.path("status").asText(""));
                    if (!status.isBlank() && !status.equalsIgnoreCase("failed")
                            && !status.equalsIgnoreCase("fail")) {
                        continue;
                    }
                    String id = c.path("controlID").asText(c.path("id").asText("C-?"));
                    String name = c.path("name").asText(c.path("controlName").asText(id));
                    String sev = c.path("severityScore").asText(c.path("severity").asText("medium"));
                    String catalogNote = enrichKubescapeCatalog(id, name, sev);
                    if (catalogNote != null && catalogNote.contains("severity=")) {
                        int idx = catalogNote.indexOf("severity=");
                        sev = catalogNote.substring(idx + "severity=".length()).split("[\\]|\\s]")[0];
                    }
                    findings.add(new FindingDraft()
                            .setTitle(id + ": " + name)
                            .setDescription("Kubescape control failed on " + resource
                                    + (catalogNote == null ? "" : catalogNote))
                            .setSeverity(mapGenericSev(sev))
                            .setCategory(FindingCategory.MISCONFIG)
                            .setSubCategory("K8S_KUBESCAPE")
                            .setLocation(resource)
                            .setEngineUsed("import:kubescape")
                            .setRawTool("kubescape")
                            .setFingerprint("kubescape|" + id + "|" + resource));
                }
            }
        }
        // summaryControls / controls top-level fallback
        JsonNode topControls = root.path("summaryDetails").path("controls");
        if (findings.isEmpty() && topControls.isObject()) {
            topControls.fields().forEachRemaining(e -> {
                JsonNode c = e.getValue();
                String status = c.path("status").asText("");
                if (!status.equalsIgnoreCase("failed") && !status.equalsIgnoreCase("fail")) return;
                String id = e.getKey();
                String name = c.path("name").asText(id);
                String sev = c.path("severityScore").asText("medium");
                String catalogNote = enrichKubescapeCatalog(id, name, sev);
                findings.add(new FindingDraft()
                        .setTitle(id + ": " + name)
                        .setDescription("Kubescape control failed on cluster"
                                + (catalogNote == null ? "" : catalogNote))
                        .setSeverity(mapGenericSev(sev))
                        .setCategory(FindingCategory.MISCONFIG)
                        .setSubCategory("K8S_KUBESCAPE")
                        .setLocation("cluster")
                        .setEngineUsed("import:kubescape")
                        .setRawTool("kubescape")
                        .setFingerprint("kubescape|" + id + "|cluster"));
            });
        }
        return findings;
    }

    /** Wave 126 — append Kubescape catalog title/severity hints from local cache. */
    private String enrichKubescapeCatalog(String controlId, String title, String sev) {
        if (kubescapeCatalogSync == null) return null;
        try {
            String resolved = KubescapeCatalogSyncService.resolveControlId(controlId);
            if (resolved == null) resolved = KubescapeCatalogSyncService.resolveControlId(title);
            if (resolved == null) return null;
            Map<String, Object> lookup = kubescapeCatalogSync.lookup(resolved, null);
            if (!Boolean.TRUE.equals(lookup.get("found"))) return null;
            Object items = lookup.get("items");
            if (!(items instanceof List<?> list) || list.isEmpty()
                    || !(list.get(0) instanceof Map<?, ?> hit)) {
                return null;
            }
            StringBuilder note = new StringBuilder(" [catalog:").append(resolved);
            if (hit.get("title") != null && !String.valueOf(hit.get("title")).isBlank()) {
                note.append("|").append(hit.get("title"));
            }
            if (hit.get("severity") != null && !String.valueOf(hit.get("severity")).isBlank()) {
                note.append("|severity=").append(hit.get("severity"));
            }
            note.append("]");
            return note.toString();
        } catch (Exception ignored) {
            return null;
        }
    }

    /** OWASP ZAP traditional JSON report. */
    private List<FindingDraft> parseZapJson(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode sites = root.path("site");
        if (!sites.isArray()) {
            // single site object
            if (root.has("alerts")) sites = mapper.createArrayNode().add(root);
            else return findings;
        }
        for (JsonNode site : sites) {
            String host = site.path("@name").asText(site.path("name").asText("zap"));
            JsonNode alerts = site.path("alerts");
            if (!alerts.isArray()) continue;
            for (JsonNode a : alerts) {
                String name = a.path("alert").asText(a.path("name").asText("ZAP alert"));
                String risk = a.path("riskdesc").asText(a.path("riskcode").asText("2"));
                String cwe = a.path("cweid").asText("");
                String plugin = a.path("pluginid").asText(a.path("alertRef").asText(name));
                String url = "";
                JsonNode instances = a.path("instances");
                if (instances.isArray() && !instances.isEmpty()) {
                    url = instances.get(0).path("uri").asText("");
                }
                if (url.isBlank()) url = a.path("url").asText(host);
                FindingDraft d = new FindingDraft()
                        .setTitle(name)
                        .setDescription(a.path("desc").asText(a.path("description").asText(name)))
                        .setSeverity(mapZapRisk(risk))
                        .setCategory(FindingCategory.DAST)
                        .setSubCategory("ZAP_IMPORT")
                        .setLocation(url)
                        .setRemediation(a.path("solution").asText(""))
                        .setEngineUsed("import:zap")
                        .setRawTool("zap")
                        .setFingerprint("zap|" + plugin + "|" + url);
                if (!cwe.isBlank() && !"0".equals(cwe) && !"-1".equals(cwe)) {
                    d.setCweId(cwe.startsWith("CWE-") ? cwe : "CWE-" + cwe);
                }
                findings.add(d);
            }
        }
        return findings;
    }

    /** Nuclei JSONL/JSON results. Wave 37. */
    private List<FindingDraft> parseNuclei(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        String trimmed = json.strip();
        List<JsonNode> rows = new ArrayList<>();
        if (trimmed.startsWith("[")) {
            JsonNode arr = mapper.readTree(trimmed);
            if (arr.isArray()) arr.forEach(rows::add);
        } else {
            for (String line : trimmed.split("\n")) {
                String t = line.strip();
                if (t.isEmpty()) continue;
                try {
                    rows.add(mapper.readTree(t));
                } catch (Exception ignored) {
                }
            }
        }
        for (JsonNode r : rows) {
            String tid = r.path("template-id").asText(r.path("templateID").asText(r.path("template").asText("nuclei")));
            String name = r.path("info").path("name").asText(tid);
            String sev = r.path("info").path("severity").asText(r.path("severity").asText("medium"));
            String host = r.path("host").asText(r.path("matched-at").asText(r.path("matched").asText("")));
            String matcher = r.path("matcher-name").asText(r.path("matcher_name").asText(""));
            findings.add(new FindingDraft()
                    .setTitle(name)
                    .setDescription("Nuclei template " + tid + (matcher.isBlank() ? "" : " matcher=" + matcher))
                    .setSeverity(mapGenericSev(sev))
                    .setCategory(FindingCategory.DAST)
                    .setSubCategory("NUCLEI_IMPORT")
                    .setLocation(host.isBlank() ? tid : host)
                    .setEngineUsed("import:nuclei")
                    .setRawTool("nuclei")
                    .setFingerprint("nuclei|" + tid + "|" + host + "|" + matcher));
        }
        return findings;
    }

    /** Faraday JSON export (vulns array or vulnerability objects). Wave 36. */
    private List<FindingDraft> parseFaraday(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode vulns = root.path("vulns");
        if (!vulns.isArray()) vulns = root.path("vulnerabilities");
        if (!vulns.isArray() && root.isArray()) vulns = root;
        if (!vulns.isArray()) return findings;
        for (JsonNode v : vulns) {
            JsonNode data = v.has("value") ? v.path("value") : v;
            String name = data.path("name").asText(data.path("title").asText("Faraday finding"));
            String sev = data.path("severity").asText(data.path("severity_score").asText("med"));
            String target = data.path("target").asText(data.path("hostnames").asText(""));
            if (target.isBlank() && data.path("hostnames").isArray() && !data.path("hostnames").isEmpty()) {
                target = data.path("hostnames").get(0).asText("");
            }
            if (target.isBlank()) target = data.path("parent").asText("workspace");
            String desc = data.path("desc").asText(data.path("description").asText(name));
            String id = data.path("_id").asText(data.path("id").asText(name));
            findings.add(new FindingDraft()
                    .setTitle(name)
                    .setDescription(desc)
                    .setSeverity(mapGenericSev(sev))
                    .setCategory(FindingCategory.DAST)
                    .setSubCategory("FARADAY_IMPORT")
                    .setLocation(target)
                    .setRemediation(data.path("resolution").asText(data.path("data").asText("")))
                    .setEngineUsed("import:faraday")
                    .setRawTool("faraday")
                    .setFingerprint("faraday|" + id + "|" + target));
        }
        return findings;
    }

    /** SonarQube issues JSON (api/issues/search or export). Wave 36. */
    private List<FindingDraft> parseSonar(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode issues = root.path("issues");
        if (!issues.isArray() && root.isArray()) issues = root;
        if (!issues.isArray()) return findings;
        for (JsonNode issue : issues) {
            String key = issue.path("key").asText(issue.path("rule").asText("sonar"));
            String rule = issue.path("rule").asText(key);
            String msg = issue.path("message").asText(rule);
            String component = issue.path("component").asText(issue.path("path").asText(""));
            int line = issue.path("line").asInt(issue.path("textRange").path("startLine").asInt(0));
            String sev = issue.path("severity").asText(issue.path("type").asText("MAJOR"));
            String type = issue.path("type").asText("VULNERABILITY");
            FindingCategory cat = "BUG".equalsIgnoreCase(type) ? FindingCategory.SAST
                    : "SECURITY_HOTSPOT".equalsIgnoreCase(type) ? FindingCategory.SAST
                    : FindingCategory.SAST;
            findings.add(new FindingDraft()
                    .setTitle(rule + ": " + (msg.length() > 80 ? msg.substring(0, 80) + "…" : msg))
                    .setDescription(msg)
                    .setSeverity(mapSonarSev(sev))
                    .setCategory(cat)
                    .setSubCategory("SONAR_IMPORT")
                    .setLocation(component + (line > 0 ? ":" + line : ""))
                    .setEngineUsed("import:sonar")
                    .setRawTool("sonarqube")
                    .setFingerprint("sonar|" + key + "|" + component + "|" + line));
        }
        return findings;
    }

    /** DefectDojo findings export JSON. Wave 36. */
    private List<FindingDraft> parseDefectDojo(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode rows = root.path("findings");
        if (!rows.isArray()) rows = root.path("results");
        if (!rows.isArray() && root.isArray()) rows = root;
        if (!rows.isArray()) return findings;
        for (JsonNode f : rows) {
            String title = f.path("title").asText(f.path("name").asText("DefectDojo finding"));
            String sev = f.path("severity").asText(f.path("numerical_severity").asText("Medium"));
            String path = f.path("file_path").asText(f.path("path").asText(""));
            int line = f.path("line").asInt(0);
            String loc = path.isBlank() ? f.path("url").asText(f.path("endpoints").asText("dd")) : path;
            if (line > 0 && !path.isBlank()) loc = path + ":" + line;
            String id = f.path("id").asText(f.path("hash_code").asText(title));
            String cwe = f.path("cwe").asText("");
            FindingDraft d = new FindingDraft()
                    .setTitle(title)
                    .setDescription(f.path("description").asText(title))
                    .setSeverity(mapGenericSev(sev))
                    .setCategory(FindingCategory.SAST)
                    .setSubCategory("DEFECTDOJO_IMPORT")
                    .setLocation(loc)
                    .setRemediation(f.path("mitigation").asText(""))
                    .setEngineUsed("import:defectdojo")
                    .setRawTool("defectdojo")
                    .setFingerprint("defectdojo|" + id + "|" + loc);
            if (!cwe.isBlank() && !"0".equals(cwe)) {
                d.setCweId(cwe.startsWith("CWE-") ? cwe : "CWE-" + cwe);
            }
            String cve = f.path("cve").asText(f.path("vuln_id_from_tool").asText(""));
            if (cve.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
                d.setCveId(cve.split(",")[0].trim());
            }
            findings.add(d);
        }
        return findings;
    }

    private static Severity mapSonarSev(String sev) {
        String s = sev == null ? "" : sev.toUpperCase(Locale.ROOT);
        return switch (s) {
            case "BLOCKER", "CRITICAL" -> Severity.CRITICAL;
            case "MAJOR", "HIGH" -> Severity.HIGH;
            case "MINOR", "MEDIUM" -> Severity.MEDIUM;
            case "INFO", "LOW" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }

    /** Greenbone/OpenVAS JSON-ish export (results array). */
    private List<FindingDraft> parseOpenvasJson(String json) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode results = root.path("results");
        if (!results.isArray()) results = root.path("report").path("results");
        if (!results.isArray() && root.isArray()) results = root;
        if (!results.isArray()) return findings;
        for (JsonNode r : results) {
            String name = r.path("name").asText(r.path("nvt").path("name").asText("OpenVAS finding"));
            String sev = r.path("severity").asText(r.path("threat").asText("medium"));
            String host = r.path("host").asText(r.path("host").path("ip").asText("host"));
            String port = r.path("port").asText("");
            String cve = r.path("nvt").path("cve").asText(r.path("cve").asText(""));
            String oid = r.path("nvt").path("oid").asText(r.path("oid").asText(name));
            FindingDraft d = new FindingDraft()
                    .setTitle(name)
                    .setDescription(r.path("description").asText(r.path("nvt").path("tags").asText(name)))
                    .setSeverity(mapGenericSev(sev))
                    .setCategory(FindingCategory.NETWORK)
                    .setSubCategory("OPENVAS_IMPORT")
                    .setLocation(host + (port.isBlank() ? "" : ":" + port))
                    .setEngineUsed("import:openvas")
                    .setRawTool("openvas")
                    .setFingerprint("openvas|" + oid + "|" + host + "|" + port);
            if (cve != null && cve.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
                d.setCveId(cve.split(",")[0].trim());
            }
            findings.add(d);
        }
        return findings;
    }

    /** Greenbone/OpenVAS XML report lite. */
    private List<FindingDraft> parseOpenvasXml(String xml) throws Exception {
        List<FindingDraft> findings = new ArrayList<>();
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setExpandEntityReferences(false);
        Document doc = factory.newDocumentBuilder()
                .parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        NodeList results = doc.getElementsByTagName("result");
        for (int i = 0; i < results.getLength(); i++) {
            Element r = (Element) results.item(i);
            String name = text(r, "name");
            String sev = text(r, "severity");
            if (sev.isBlank()) sev = text(r, "threat");
            String host = text(r, "host");
            String port = text(r, "port");
            Element nvt = firstChild(r, "nvt");
            String oid = nvt == null ? name : nvt.getAttribute("oid");
            if (oid == null || oid.isBlank()) oid = name;
            String cve = nvt == null ? "" : text(nvt, "cve");
            if (name.isBlank()) name = nvt == null ? "OpenVAS finding" : text(nvt, "name");
            FindingDraft d = new FindingDraft()
                    .setTitle(name)
                    .setDescription(text(r, "description"))
                    .setSeverity(mapGenericSev(sev.isBlank() ? "medium" : sev))
                    .setCategory(FindingCategory.NETWORK)
                    .setSubCategory("OPENVAS_IMPORT")
                    .setLocation(host + (port.isBlank() ? "" : ":" + port))
                    .setEngineUsed("import:openvas-xml")
                    .setRawTool("openvas")
                    .setFingerprint("openvas|" + oid + "|" + host + "|" + port);
            if (cve.toUpperCase(Locale.ROOT).startsWith("CVE-")) {
                d.setCveId(cve.split(",")[0].trim());
            }
            findings.add(d);
        }
        return findings;
    }

    private static String text(Element parent, String tag) {
        NodeList nl = parent.getElementsByTagName(tag);
        if (nl.getLength() == 0) return "";
        return nl.item(0).getTextContent() == null ? "" : nl.item(0).getTextContent().trim();
    }

    private static Element firstChild(Element parent, String tag) {
        NodeList nl = parent.getElementsByTagName(tag);
        if (nl.getLength() == 0) return null;
        return (Element) nl.item(0);
    }

    private static Severity mapZapRisk(String risk) {
        String r = risk == null ? "" : risk.toLowerCase(Locale.ROOT);
        if (r.startsWith("3") || r.contains("high")) return Severity.HIGH;
        if (r.startsWith("2") || r.contains("medium")) return Severity.MEDIUM;
        if (r.startsWith("1") || r.contains("low")) return Severity.LOW;
        if (r.startsWith("0") || r.contains("info")) return Severity.INFO;
        if (r.contains("critical")) return Severity.CRITICAL;
        return Severity.MEDIUM;
    }

    private static Severity mapGenericSev(String sev) {
        String s = sev == null ? "" : sev.toLowerCase(Locale.ROOT).trim();
        if (s.contains("crit") || s.equals("4") || s.startsWith("9") || s.startsWith("8")) return Severity.CRITICAL;
        if (s.contains("high") || s.equals("3") || s.startsWith("7") || s.startsWith("6")) return Severity.HIGH;
        if (s.contains("med") || s.equals("2") || s.startsWith("4") || s.startsWith("5")) return Severity.MEDIUM;
        if (s.contains("low") || s.equals("1") || s.startsWith("0")) return Severity.LOW;
        if (s.contains("info") || s.contains("log")) return Severity.INFO;
        try {
            double n = Double.parseDouble(s);
            if (n >= 9) return Severity.CRITICAL;
            if (n >= 7) return Severity.HIGH;
            if (n >= 4) return Severity.MEDIUM;
            if (n > 0) return Severity.LOW;
        } catch (Exception ignored) {
        }
        return Severity.MEDIUM;
    }

    private List<FindingDraft> parseSarif(String json) throws Exception {
        List<FindingDraft> out = new ArrayList<>();
        JsonNode root = mapper.readTree(json);
        JsonNode runs = root.get("runs");
        if (runs == null || !runs.isArray()) return out;
        for (JsonNode run : runs) {
            String tool = run.path("tool").path("driver").path("name").asText("sarif");
            JsonNode results = run.get("results");
            if (results == null) continue;
            for (JsonNode r : results) {
                String rule = r.path("ruleId").asText("rule");
                String msg = r.path("message").path("text").asText(rule);
                String level = r.path("level").asText("warning");
                String file = "";
                int line = 0;
                JsonNode locs = r.get("locations");
                if (locs != null && locs.isArray() && !locs.isEmpty()) {
                    JsonNode pl = locs.get(0).path("physicalLocation");
                    file = pl.path("artifactLocation").path("uri").asText("");
                    line = pl.path("region").path("startLine").asInt(0);
                }
                out.add(new FindingDraft()
                        .setTitle(rule + ": " + (msg.length() > 80 ? msg.substring(0, 80) + "…" : msg))
                        .setDescription(msg)
                        .setSeverity(mapLevel(level))
                        .setCategory(FindingCategory.SAST)
                        .setLocation(file + (line > 0 ? ":" + line : ""))
                        .setEngineUsed("import:" + tool)
                        .setRawTool("import:" + tool)
                        .setFingerprint("sarif|" + tool + "|" + rule + "|" + file + "|" + line));
            }
        }
        return out;
    }

    private Severity mapLevel(String level) {
        return switch (level.toLowerCase(Locale.ROOT)) {
            case "error" -> Severity.HIGH;
            case "warning" -> Severity.MEDIUM;
            case "note", "none" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }

    private Severity mapSemgrep(String s) {
        return switch (s.toUpperCase(Locale.ROOT)) {
            case "ERROR", "CRITICAL" -> Severity.CRITICAL;
            case "WARNING", "HIGH" -> Severity.HIGH;
            case "INFO", "LOW" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }
}
