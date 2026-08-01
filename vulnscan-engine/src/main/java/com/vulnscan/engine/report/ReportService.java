package com.vulnscan.engine.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.core.repository.ScanJobRepository;
import com.vulnscan.core.repository.SbomRepository;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Locale;
import java.util.UUID;

@Service
public class ReportService {

    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final SbomRepository sbomRepository;
    private final ObjectMapper mapper = new ObjectMapper();

    public ReportService(ScanJobRepository scanJobRepository, FindingRepository findingRepository,
                         SbomRepository sbomRepository) {
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.sbomRepository = sbomRepository;
    }

    public String report(UUID scanId, String format) {
        ScanJobEntity job = scanJobRepository.findById(scanId)
                .orElseThrow(() -> new IllegalArgumentException("Scan not found"));
        List<FindingEntity> findings = findingRepository.findByScanJobId(scanId);
        return switch (format.toLowerCase(Locale.ROOT)) {
            case "sarif" -> toSarif(job, findings);
            case "sbom", "cyclonedx" -> sbomRepository.findFirstByScanJobIdOrderByCreatedAtDesc(scanId)
                    .map(SbomEntity::getContent)
                    .orElseThrow(() -> new IllegalArgumentException("No SBOM for scan; run targetType=SBOM"));
            case "spdx", "spdx-json" -> toSpdxLite(job, findings);
            case "html", "exec" -> toExecHtml(job, findings);
            case "csv" -> toCsv(job, findings);
            default -> toJson(job, findings);
        };
    }

    /** SPDX 2.3 JSON lite from findings/packages — Dependency-Track export parity cue, not full SPDX tooling. */
    private String toSpdxLite(ScanJobEntity job, List<FindingEntity> findings) {
        try {
            ObjectNode root = mapper.createObjectNode();
            root.put("spdxVersion", "SPDX-2.3");
            root.put("dataLicense", "CC0-1.0");
            root.put("SPDXID", "SPDXRef-DOCUMENT");
            root.put("name", "vulnscan-scan-" + job.getId());
            root.put("documentNamespace", "https://vulnscan.local/spdx/" + job.getId());
            ObjectNode creation = root.putObject("creationInfo");
            creation.put("created", java.time.Instant.now().toString());
            creation.putArray("creators").add("Tool: vulnscan-0.1.0");
            ArrayNode packages = root.putArray("packages");
            ArrayNode relationships = root.putArray("relationships");
            int i = 0;
            for (FindingEntity f : findings) {
                String pkgName = f.getPackageName();
                if (pkgName == null || pkgName.isBlank()) {
                    if (f.getCveId() == null || f.getCveId().isBlank()) continue;
                    pkgName = f.getCveId();
                }
                String spdxId = "SPDXRef-Package-" + (++i);
                ObjectNode p = packages.addObject();
                p.put("SPDXID", spdxId);
                p.put("name", pkgName);
                p.put("versionInfo", f.getPackageVersion() == null ? "NOASSERTION" : f.getPackageVersion());
                p.put("downloadLocation", "NOASSERTION");
                p.put("licenseConcluded", "NOASSERTION");
                p.put("licenseDeclared", "NOASSERTION");
                p.put("copyrightText", "NOASSERTION");
                if (f.getCveId() != null && !f.getCveId().isBlank()) {
                    p.putArray("externalRefs").addObject()
                            .put("referenceCategory", "SECURITY")
                            .put("referenceType", "advisory")
                            .put("referenceLocator", f.getCveId());
                }
                ObjectNode rel = relationships.addObject();
                rel.put("spdxElementId", "SPDXRef-DOCUMENT");
                rel.put("relationshipType", "DESCRIBES");
                rel.put("relatedSpdxElement", spdxId);
            }
            if (packages.isEmpty()) {
                ObjectNode p = packages.addObject();
                p.put("SPDXID", "SPDXRef-Package-scan");
                p.put("name", job.getTarget() == null ? "scan-target" : job.getTarget());
                p.put("downloadLocation", "NOASSERTION");
                p.put("licenseConcluded", "NOASSERTION");
                p.put("licenseDeclared", "NOASSERTION");
                p.put("copyrightText", "NOASSERTION");
            }
            root.put("comment", "SPDX-lite export from VulnScan findings — not full Dependency-Track SPDX tooling");
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String toCsv(ScanJobEntity job, List<FindingEntity> findings) {
        StringBuilder sb = new StringBuilder();
        sb.append("scanId,severity,category,title,location,cveId,riskScore,status,fingerprint\n");
        for (FindingEntity f : findings) {
            sb.append(csv(job.getId().toString())).append(',')
                    .append(csv(f.getSeverity() == null ? "" : f.getSeverity().name())).append(',')
                    .append(csv(f.getCategory() == null ? "" : f.getCategory().name())).append(',')
                    .append(csv(f.getTitle())).append(',')
                    .append(csv(f.getLocation())).append(',')
                    .append(csv(f.getCveId())).append(',')
                    .append(f.getRiskScore()).append(',')
                    .append(csv(f.getStatus() == null ? "" : f.getStatus().name())).append(',')
                    .append(csv(f.getFingerprint()))
                    .append('\n');
        }
        return sb.toString();
    }

    private static String csv(String s) {
        if (s == null) return "";
        String v = s.replace("\"", "\"\"");
        if (v.contains(",") || v.contains("\"") || v.contains("\n") || v.contains("\r")) {
            return "\"" + v + "\"";
        }
        return v;
    }

    private String toJson(ScanJobEntity job, List<FindingEntity> findings) {
        try {
            ObjectNode root = mapper.createObjectNode();
            root.put("scanId", job.getId().toString());
            root.put("status", job.getStatus().name());
            root.put("targetType", job.getTargetType().name());
            root.put("target", job.getTarget());
            root.put("enginesUsed", job.getEnginesUsed());
            ArrayNode arr = root.putArray("findings");
            for (FindingEntity f : findings) {
                ObjectNode n = arr.addObject();
                n.put("title", f.getTitle());
                n.put("severity", f.getSeverity().name());
                n.put("riskScore", f.getRiskScore());
                n.put("category", f.getCategory().name());
                n.put("location", f.getLocation());
                n.put("cveId", f.getCveId());
                n.put("fingerprint", f.getFingerprint());
            }
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String toSarif(ScanJobEntity job, List<FindingEntity> findings) {
        try {
            ObjectNode root = mapper.createObjectNode();
            root.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
            root.put("version", "2.1.0");
            ArrayNode runs = root.putArray("runs");
            ObjectNode run = runs.addObject();
            ObjectNode tool = run.putObject("tool").putObject("driver");
            tool.put("name", "vulnscan");
            tool.put("version", "0.1.0");
            ArrayNode results = run.putArray("results");
            for (FindingEntity f : findings) {
                ObjectNode r = results.addObject();
                r.put("ruleId", f.getCategory().name());
                r.put("level", mapLevel(f.getSeverity().name()));
                r.putObject("message").put("text", f.getTitle() + (f.isRedacted() ? " [redacted]" : ""));
                if (f.getLocation() != null) {
                    ArrayNode locs = r.putArray("locations");
                    ObjectNode loc = locs.addObject().putObject("physicalLocation");
                    String[] parts = f.getLocation().split(":");
                    loc.putObject("artifactLocation").put("uri", parts[0]);
                    if (parts.length > 1) {
                        try {
                            loc.putObject("region").put("startLine", Integer.parseInt(parts[1].replaceAll("\\D.*", "")));
                        } catch (Exception ignored) {
                        }
                    }
                }
            }
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private String toExecHtml(ScanJobEntity job, List<FindingEntity> findings) {
        long critical = findings.stream().filter(f -> f.getSeverity().name().equals("CRITICAL")).count();
        long high = findings.stream().filter(f -> f.getSeverity().name().equals("HIGH")).count();
        StringBuilder sb = new StringBuilder();
        sb.append("<!doctype html><html><head><meta charset='utf-8'><title>VulnScan Executive Report</title>");
        sb.append("<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse;width:100%}");
        sb.append("td,th{border:1px solid #ddd;padding:.4rem;text-align:left}.crit{color:#b00020}.high{color:#c45c00}</style></head><body>");
        sb.append("<h1>VulnScan Executive Summary</h1>");
        sb.append("<p>Scan ").append(job.getId()).append(" — ").append(job.getTargetType()).append(" — ")
                .append(escape(job.getTarget())).append("</p>");
        sb.append("<p>Status: <b>").append(job.getStatus()).append("</b> | Engine: ")
                .append(escape(String.valueOf(job.getEnginesUsed()))).append("</p>");
        long slaBreached = findings.stream().filter(FindingEntity::isSlaBreached).count();
        long unassigned = findings.stream()
                .filter(f -> f.getAssignee() == null || f.getAssignee().isBlank()).count();
        sb.append("<p>Critical: <span class='crit'>").append(critical)
                .append("</span> | High: <span class='high'>").append(high)
                .append("</span> | Total: ").append(findings.size())
                .append(" | SLA breached: ").append(slaBreached)
                .append(" | Unassigned: ").append(unassigned).append("</p>");
        sb.append("<table><tr><th>Severity</th><th>Risk</th><th>Category</th><th>Title</th><th>Assignee</th><th>Location</th></tr>");
        findings.stream().sorted((a, b) -> Integer.compare(b.getRiskScore(), a.getRiskScore())).limit(50).forEach(f -> {
            sb.append("<tr><td>").append(f.getSeverity()).append("</td><td>").append(f.getRiskScore())
                    .append("</td><td>").append(f.getCategory()).append("</td><td>")
                    .append(escape(f.getTitle())).append("</td><td>")
                    .append(escape(f.getAssignee() == null ? "—" : f.getAssignee())).append("</td><td>")
                    .append(escape(String.valueOf(f.getLocation()))).append("</td></tr>");
        });
        sb.append("</table></body></html>");
        return sb.toString();
    }

    private String mapLevel(String severity) {
        return switch (severity) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM" -> "warning";
            default -> "note";
        };
    }

    private String escape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
