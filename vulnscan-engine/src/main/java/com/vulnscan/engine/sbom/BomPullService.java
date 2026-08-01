package com.vulnscan.engine.sbom;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.engine.audit.AuditService;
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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 45 — Dependency-Track BOM pull sync lite.
 * Live pull when {@code VULNSCAN_DT_URL} + {@code VULNSCAN_DT_API_KEY} set; otherwise exports local SBOMs as pull payload.
 */
@Service
public class BomPullService {

    private final SbomRepository sbomRepository;
    private final ApplicationRepository applicationRepository;
    private final BomUploadService bomUploadService;
    private final AuditService auditService;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();

    public BomPullService(SbomRepository sbomRepository,
                          ApplicationRepository applicationRepository,
                          BomUploadService bomUploadService,
                          AuditService auditService) {
        this.sbomRepository = sbomRepository;
        this.applicationRepository = applicationRepository;
        this.bomUploadService = bomUploadService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> exportLocal(UUID tenantId, int limit) {
        int cap = Math.max(1, Math.min(limit, 50));
        List<Map<String, Object>> boms = new ArrayList<>();
        for (SbomEntity s : sbomRepository.findAll()) {
            if (boms.size() >= cap) break;
            ApplicationEntity app = s.getApplicationId() == null ? null
                    : applicationRepository.findById(s.getApplicationId()).orElse(null);
            if (tenantId != null && app != null && app.getTenantId() != null
                    && !tenantId.equals(app.getTenantId())) continue;
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("sbomId", s.getId().toString());
            row.put("projectName", app == null ? s.getTarget() : app.getName());
            row.put("projectVersion", s.getProjectVersion() == null
                    ? (app == null || app.getVersion() == null ? "latest" : app.getVersion())
                    : s.getProjectVersion());
            row.put("format", s.getFormat());
            row.put("createdAt", s.getCreatedAt() == null ? null : s.getCreatedAt().toString());
            row.put("bomBase64", Base64.getEncoder().encodeToString(
                    (s.getContent() == null ? "{}" : s.getContent()).getBytes(StandardCharsets.UTF_8)));
            boms.add(row);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("count", boms.size());
        out.put("boms", boms);
        out.put("source", "local");
        out.put("cue", "DT-style BOM pull export — POST /bom/pull to sync from remote DT when configured");
        return out;
    }

    @Transactional
    public Map<String, Object> pull(Map<String, Object> body, UUID tenantId, String actor) {
        boolean dryRun = body == null || body.get("dryRun") == null
                || Boolean.parseBoolean(String.valueOf(body.get("dryRun")));
        String base = System.getenv().getOrDefault("VULNSCAN_DT_URL", "");
        String key = System.getenv().getOrDefault("VULNSCAN_DT_API_KEY", "");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("dryRun", dryRun);
        out.put("at", Instant.now().toString());

        if (base.isBlank() || key.isBlank()) {
            Map<String, Object> local = exportLocal(tenantId, 20);
            out.put("source", "local-fallback");
            out.put("pulled", 0);
            out.put("exported", local.get("count"));
            out.put("boms", local.get("boms"));
            out.put("cue", "No VULNSCAN_DT_URL/API_KEY — returning local BOM export; set env for live DT pull");
            return out;
        }

        try {
            String url = base.replaceAll("/+$", "") + "/api/v1/bom/cyclonedx/project";
            // Optional project uuid from body
            if (body != null && body.get("projectUuid") != null) {
                url += "?uuid=" + body.get("projectUuid");
            }
            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(30))
                    .header("X-Api-Key", key)
                    .header("Accept", "application/vnd.cyclonedx+json, application/json")
                    .GET()
                    .build();
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            out.put("httpStatus", resp.statusCode());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300 || resp.body() == null || resp.body().isBlank()) {
                out.put("pulled", 0);
                out.put("error", "DT pull failed status=" + resp.statusCode());
                out.put("cue", "Live DT pull failed — check VULNSCAN_DT_URL/API_KEY and projectUuid");
                return out;
            }
            if (dryRun) {
                out.put("pulled", 0);
                out.put("wouldUpload", true);
                out.put("bomBytes", resp.body().length());
                out.put("cue", "Dry-run DT pull — set dryRun=false to upload into VulnScan");
                return out;
            }
            Map<String, Object> uploadBody = new LinkedHashMap<>();
            uploadBody.put("projectName", body != null && body.get("projectName") != null
                    ? body.get("projectName") : "dt-pull");
            uploadBody.put("projectVersion", body != null && body.get("projectVersion") != null
                    ? body.get("projectVersion") : "latest");
            uploadBody.put("autoCreate", true);
            uploadBody.put("bom", resp.body());
            Map<String, Object> uploaded = bomUploadService.upload(uploadBody, tenantId, actor);
            out.put("pulled", 1);
            out.put("upload", uploaded);
            auditService.record("BOM_PULL", actor, "Sbom", String.valueOf(uploaded.get("sbomId")),
                    "from=DT", tenantId);
            out.put("cue", "Pulled CycloneDX BOM from Dependency-Track and stored locally");
            return out;
        } catch (Exception e) {
            out.put("pulled", 0);
            out.put("error", e.getMessage());
            out.put("cue", "DT pull error");
            return out;
        }
    }
}
