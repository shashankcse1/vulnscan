package com.vulnscan.engine.integrations;

import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.entity.ScanJobEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 40 — DefectDojo findings export / push (inverse of Wave 36 import). Dry-run by default.
 */
@Service
public class DefectDojoExportService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public DefectDojoExportService(FindingRepository findingRepository,
                                   AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> export(Map<String, Object> body) {
        List<FindingEntity> findings = select(body);
        List<Map<String, Object>> results = new ArrayList<>();
        for (FindingEntity f : findings) {
            if (results.size() >= 500) break;
            results.add(toDefectDojoFinding(f));
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", results.size());
        out.put("findings", results);
        out.put("format", "defectdojo-findings-v2-lite");
        out.put("cue", "DefectDojo-compatible findings JSON — POST /integrations/defectdojo/push to deliver");
        return out;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> push(Map<String, Object> body, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        boolean confirm = body != null && Boolean.parseBoolean(String.valueOf(body.get("confirmAction")));
        Map<String, Object> payload = export(body);
        Map<String, Object> out = new LinkedHashMap<>(payload);
        out.put("dryRun", dryRun || !confirm);
        String base = System.getenv().getOrDefault("VULNSCAN_DEFECTDOJO_URL", "");
        String token = System.getenv().getOrDefault("VULNSCAN_DEFECTDOJO_TOKEN", "");
        if (dryRun || !confirm || base.isBlank() || token.isBlank()) {
            out.put("pushed", false);
            out.put("cue", "Dry-run DefectDojo push — set VULNSCAN_DEFECTDOJO_URL/TOKEN + confirmAction=true for live");
            auditService.record("DEFECTDOJO_EXPORT", actor, "Integration", "defectdojo",
                    "dryRun count=" + out.get("count"), null);
            return out;
        }
        try {
            String url = base.replaceAll("/$", "") + "/api/v2/findings/";
            String json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(payload);
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Token " + token)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json))
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            out.put("pushed", resp.statusCode() >= 200 && resp.statusCode() < 300);
            out.put("httpStatus", resp.statusCode());
            out.put("responseSnippet", resp.body() == null ? ""
                    : resp.body().substring(0, Math.min(200, resp.body().length())));
        } catch (Exception e) {
            out.put("pushed", false);
            out.put("error", e.getMessage());
        }
        auditService.record("DEFECTDOJO_PUSH", actor, "Integration", "defectdojo",
                "pushed=" + out.get("pushed"), null);
        out.put("cue", "Live DefectDojo push attempted");
        return out;
    }

    private List<FindingEntity> select(Map<String, Object> body) {
        if (body != null && body.get("findingIds") instanceof List<?> ids) {
            List<FindingEntity> out = new ArrayList<>();
            for (Object o : ids) {
                try {
                    findingRepository.findById(UUID.fromString(String.valueOf(o))).ifPresent(out::add);
                } catch (Exception ignored) {
                }
            }
            return out;
        }
        if (body != null && body.get("scanId") != null) {
            UUID scanId = UUID.fromString(String.valueOf(body.get("scanId")));
            return findingRepository.findAll().stream()
                    .filter(f -> f.getScanJob() != null && scanId.equals(f.getScanJob().getId()))
                    .toList();
        }
        return findingRepository.findAll().stream()
                .filter(f -> f.getStatus() == null || f.getStatus() == FindingStatus.OPEN)
                .limit(200)
                .toList();
    }

    private Map<String, Object> toDefectDojoFinding(FindingEntity f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("title", f.getTitle());
        m.put("severity", f.getSeverity() == null ? "Info" : capitalize(f.getSeverity().name()));
        m.put("description", f.getDescription() == null ? f.getTitle() : f.getDescription());
        m.put("file_path", f.getLocation());
        m.put("unique_id_from_tool", f.getFingerprint());
        m.put("vuln_id_from_tool", f.getCveId() == null ? f.getFingerprint() : f.getCveId());
        m.put("cve", f.getCveId());
        m.put("component_name", f.getPackageName());
        m.put("component_version", f.getPackageVersion());
        m.put("active", f.getStatus() == null || f.getStatus() == FindingStatus.OPEN);
        m.put("verified", false);
        m.put("false_p", f.getStatus() == FindingStatus.FALSE_POSITIVE);
        m.put("duplicate", false);
        m.put("out_of_scope", false);
        m.put("risk_accepted", f.getStatus() == FindingStatus.ACCEPTED);
        m.put("date", (f.getFirstSeen() == null ? Instant.now() : f.getFirstSeen()).toString());
        ScanJobEntity job = null;
        try { job = f.getScanJob(); } catch (Exception ignored) { }
        if (job != null) {
            m.put("test_title", job.getTargetType() == null ? "VulnScan" : job.getTargetType().name());
            m.put("engagement_name", job.getTarget());
        }
        return m;
    }

    private static String capitalize(String s) {
        if (s == null || s.isBlank()) return "Info";
        String lower = s.toLowerCase();
        return Character.toUpperCase(lower.charAt(0)) + lower.substring(1);
    }
}
