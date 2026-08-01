package com.vulnscan.engine.vex;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.suppress.SuppressionService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 31 — OpenVEX lite export/import over suppressions (Dependency-Track / supply-chain parity).
 */
@Service
public class OpenVexService {

    private final SuppressionService suppressionService;
    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public OpenVexService(SuppressionService suppressionService,
                          FindingRepository findingRepository,
                          AuditService auditService) {
        this.suppressionService = suppressionService;
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    /**
     * Wave 45 — push OpenVEX document to a remote endpoint (dry-run default).
     * Live: {@code VULNSCAN_VEX_PUSH_URL} (+ optional {@code VULNSCAN_VEX_PUSH_TOKEN}) + confirmAction.
     */
    public Map<String, Object> push(Map<String, Object> body, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirm = body != null && Boolean.parseBoolean(String.valueOf(body.get("confirmAction")));
        String doc = exportOpenVex();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun || !confirm);
        out.put("bytes", doc.length());
        out.put("documentPreview", doc.length() > 400 ? doc.substring(0, 400) + "…" : doc);
        String url = System.getenv().getOrDefault("VULNSCAN_VEX_PUSH_URL", "");
        String token = System.getenv().getOrDefault("VULNSCAN_VEX_PUSH_TOKEN", "");
        if (dryRun || !confirm || url.isBlank()) {
            out.put("pushed", false);
            out.put("cue", "OpenVEX push dry-run — set VULNSCAN_VEX_PUSH_URL + confirmAction=true for live");
            auditService.record("VEX_PUSH_PLAN", actor, "OpenVEX", "push", "dryRun bytes=" + doc.length());
            return out;
        }
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(30))
                    .header("Content-Type", "application/vnd.openvex+json")
                    .header("Accept", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(doc, StandardCharsets.UTF_8));
            if (!token.isBlank()) b.header("Authorization", "Bearer " + token);
            HttpResponse<String> resp = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            out.put("pushed", resp.statusCode() >= 200 && resp.statusCode() < 300);
            out.put("httpStatus", resp.statusCode());
            out.put("responseSnippet", resp.body() == null ? ""
                    : resp.body().substring(0, Math.min(200, resp.body().length())));
            auditService.record("VEX_PUSH", actor, "OpenVEX", "push",
                    "status=" + resp.statusCode());
            out.put("cue", "OpenVEX push attempted");
        } catch (Exception e) {
            out.put("pushed", false);
            out.put("error", e.getMessage());
            out.put("cue", "OpenVEX push failed");
        }
        return out;
    }

    public String exportOpenVex() {
        try {
            ObjectNode doc = baseDoc("https://vulnscan.local/vex/" + UUID.randomUUID());
            ArrayNode statements = doc.putArray("statements");
            Map<String, FindingEntity> byFp = indexFindings();
            for (SuppressionEntity s : suppressionService.list()) {
                if (s.getExpiresOn() != null && s.getExpiresOn().isBefore(Instant.now())) continue;
                ObjectNode st = statements.addObject();
                FindingEntity f = byFp.get(s.getFingerprint());
                String vuln = f != null && f.getCveId() != null && !f.getCveId().isBlank()
                        ? f.getCveId() : "VULNSCAN:" + s.getFingerprint();
                st.putObject("vulnerability").put("name", vuln);
                ArrayNode products = st.putArray("products");
                ObjectNode prod = products.addObject();
                if (f != null && f.getPackageName() != null && !f.getPackageName().isBlank()) {
                    String ver = f.getPackageVersion() == null ? "" : "@" + f.getPackageVersion();
                    prod.put("@id", "pkg:generic/" + f.getPackageName() + ver);
                } else {
                    prod.put("@id", "pkg:vulnscan/fingerprint/" + s.getFingerprint());
                }
                st.put("status", mapStatus(s.getReasonCode()));
                String justification = mapJustification(s.getReasonCode());
                if (justification != null) st.put("justification", justification);
                st.put("status_notes", s.getReason() == null ? "" : s.getReason());
                if (s.getTicket() != null && !s.getTicket().isBlank()) {
                    st.put("action_statement", "ticket:" + s.getTicket());
                }
            }
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(doc);
        } catch (Exception e) {
            throw new IllegalStateException("OpenVEX export failed: " + e.getMessage(), e);
        }
    }

    public String exportForScan(UUID scanId, List<FindingEntity> findings) {
        try {
            ObjectNode doc = baseDoc("https://vulnscan.local/vex/scan/" + scanId);
            ArrayNode statements = doc.putArray("statements");
            Map<String, SuppressionEntity> byFp = new LinkedHashMap<>();
            for (SuppressionEntity s : suppressionService.list()) {
                byFp.put(s.getFingerprint(), s);
            }
            for (FindingEntity f : findings) {
                if (f.getCveId() == null || f.getCveId().isBlank()) continue;
                SuppressionEntity s = f.getFingerprint() == null ? null : byFp.get(f.getFingerprint());
                ObjectNode st = statements.addObject();
                st.putObject("vulnerability").put("name", f.getCveId());
                ArrayNode products = st.putArray("products");
                ObjectNode prod = products.addObject();
                if (f.getPackageName() != null && !f.getPackageName().isBlank()) {
                    String ver = f.getPackageVersion() == null ? "" : "@" + f.getPackageVersion();
                    prod.put("@id", "pkg:generic/" + f.getPackageName() + ver);
                } else {
                    prod.put("@id", "pkg:vulnscan/finding/" + f.getId());
                }
                if (s != null) {
                    st.put("status", mapStatus(s.getReasonCode()));
                    String j = mapJustification(s.getReasonCode());
                    if (j != null) st.put("justification", j);
                    st.put("status_notes", s.getReason() == null ? "" : s.getReason());
                } else {
                    st.put("status", "under_investigation");
                    st.put("status_notes", "No waiver — open finding");
                }
            }
            return mapper.writerWithDefaultPrettyPrinter().writeValueAsString(doc);
        } catch (Exception e) {
            throw new IllegalStateException("OpenVEX scan export failed: " + e.getMessage(), e);
        }
    }

    @Transactional
    public Map<String, Object> importOpenVex(String json, String actor) {
        int created = 0;
        int skipped = 0;
        List<String> errors = new ArrayList<>();
        try {
            JsonNode root = mapper.readTree(json);
            JsonNode statements = root.get("statements");
            if (statements == null || !statements.isArray()) {
                throw new IllegalArgumentException("OpenVEX statements array required");
            }
            Map<String, FindingEntity> byCve = new LinkedHashMap<>();
            Map<String, FindingEntity> byFp = indexFindings();
            for (FindingEntity f : byFp.values()) {
                if (f.getCveId() != null && !f.getCveId().isBlank()) {
                    byCve.putIfAbsent(f.getCveId().toUpperCase(Locale.ROOT), f);
                }
            }
            for (JsonNode st : statements) {
                String status = st.path("status").asText("").toLowerCase(Locale.ROOT);
                if (status.isBlank() || "under_investigation".equals(status) || "affected".equals(status)) {
                    skipped++;
                    continue;
                }
                String vuln = st.path("vulnerability").path("name").asText("");
                String notes = st.path("status_notes").asText("Imported from OpenVEX");
                String fingerprint = null;
                if (vuln.startsWith("VULNSCAN:")) {
                    fingerprint = vuln.substring("VULNSCAN:".length());
                } else if (!vuln.isBlank()) {
                    FindingEntity f = byCve.get(vuln.toUpperCase(Locale.ROOT));
                    if (f != null) fingerprint = f.getFingerprint();
                }
                if (fingerprint == null || fingerprint.isBlank()) {
                    // try product id fingerprint path
                    JsonNode products = st.get("products");
                    if (products != null && products.isArray() && products.size() > 0) {
                        String pid = products.get(0).path("@id").asText("");
                        if (pid.contains("/fingerprint/")) {
                            fingerprint = pid.substring(pid.lastIndexOf('/') + 1);
                        }
                    }
                }
                if (fingerprint == null || fingerprint.isBlank()) {
                    errors.add("No fingerprint for " + vuln);
                    skipped++;
                    continue;
                }
                WaiverReasonCode code = mapReason(status, st.path("justification").asText(""));
                try {
                    String ticket = "false_positive".equals(status) ? null : "vex-import";
                    suppressionService.create(fingerprint, notes, code.name(), ticket, null, actor);
                    created++;
                } catch (Exception e) {
                    errors.add(fingerprint + ": " + e.getMessage());
                    skipped++;
                }
            }
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid OpenVEX: " + e.getMessage(), e);
        }
        auditService.record("VEX_IMPORT", actor, "OpenVEX", "batch", "created=" + created + " skipped=" + skipped);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("created", created);
        out.put("skipped", skipped);
        out.put("errors", errors);
        out.put("cue", "OpenVEX → suppressions (Dependency-Track / supply-chain exception exchange lite)");
        return out;
    }

    private ObjectNode baseDoc(String id) {
        ObjectNode doc = mapper.createObjectNode();
        doc.put("@context", "https://openvex.dev/ns/v0.2.0");
        doc.put("@id", id);
        doc.put("author", "vulnscan");
        doc.put("role", "document creator");
        doc.put("timestamp", Instant.now().toString());
        doc.put("version", 1);
        return doc;
    }

    private Map<String, FindingEntity> indexFindings() {
        Map<String, FindingEntity> byFp = new LinkedHashMap<>();
        for (FindingEntity f : findingRepository.findTop200ByOrderByRiskScoreDesc()) {
            if (f.getFingerprint() != null) byFp.putIfAbsent(f.getFingerprint(), f);
        }
        return byFp;
    }

    public static String mapStatus(WaiverReasonCode code) {
        if (code == null) return "not_affected";
        return switch (code) {
            case FALSE_POSITIVE -> "false_positive";
            case ACCEPTED_RISK, WONT_FIX, COMPENSATING_CONTROL, PENDING_FIX, DUPLICATE, OTHER -> "not_affected";
        };
    }

    public static String mapJustification(WaiverReasonCode code) {
        if (code == null) return null;
        return switch (code) {
            case FALSE_POSITIVE -> "component_not_present";
            case COMPENSATING_CONTROL -> "vulnerable_code_not_in_execute_path";
            case ACCEPTED_RISK, WONT_FIX -> "inline_mitigations_already_exist";
            default -> null;
        };
    }

    static WaiverReasonCode mapReason(String status, String justification) {
        if ("false_positive".equals(status)) return WaiverReasonCode.FALSE_POSITIVE;
        String j = justification == null ? "" : justification.toLowerCase(Locale.ROOT);
        if (j.contains("not_in_execute") || j.contains("not present")) return WaiverReasonCode.COMPENSATING_CONTROL;
        return WaiverReasonCode.ACCEPTED_RISK;
    }
}
