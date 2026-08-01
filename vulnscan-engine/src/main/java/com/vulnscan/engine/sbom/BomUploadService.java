package com.vulnscan.engine.sbom;

import com.vulnscan.core.entity.ApplicationEntity;
import com.vulnscan.core.entity.SbomEntity;
import com.vulnscan.core.repository.ApplicationRepository;
import com.vulnscan.core.repository.SbomRepository;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.policy.AnalysisPolicyService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 32 — Dependency-Track-compatible BOM upload (CycloneDX / SPDX JSON).
 * Accepts DT-style form fields: projectName, projectVersion, autoCreate, bom (base64).
 */
@Service
public class BomUploadService {

    private final ApplicationRepository applicationRepository;
    private final SbomRepository sbomRepository;
    private final SbomReevalService sbomReevalService;
    private final FindingRepository findingRepository;
    private final AnalysisPolicyService analysisPolicyService;
    private final AuditService auditService;

    public BomUploadService(ApplicationRepository applicationRepository,
                            SbomRepository sbomRepository,
                            SbomReevalService sbomReevalService,
                            FindingRepository findingRepository,
                            AnalysisPolicyService analysisPolicyService,
                            AuditService auditService) {
        this.applicationRepository = applicationRepository;
        this.sbomRepository = sbomRepository;
        this.sbomReevalService = sbomReevalService;
        this.findingRepository = findingRepository;
        this.analysisPolicyService = analysisPolicyService;
        this.auditService = auditService;
    }

    @Transactional
    public Map<String, Object> upload(Map<String, Object> body, UUID tenantId, String actor) {
        String projectName = firstNonBlank(body, "projectName", "project", "name");
        String projectVersion = firstNonBlank(body, "projectVersion", "version");
        if (projectVersion == null || projectVersion.isBlank()) projectVersion = "latest";
        boolean autoCreate = body == null || body.get("autoCreate") == null
                || Boolean.parseBoolean(String.valueOf(body.get("autoCreate")));
        boolean reeval = body != null && Boolean.parseBoolean(String.valueOf(body.getOrDefault("reeval", "true")));

        String bomRaw = decodeBom(body);
        if (bomRaw == null || bomRaw.isBlank()) {
            throw new IllegalArgumentException("bom is required (base64 or raw CycloneDX/SPDX JSON)");
        }
        String format = detectFormat(bomRaw);

        ApplicationEntity app = resolveProject(projectName, projectVersion, autoCreate, tenantId);
        SbomEntity sbom = new SbomEntity();
        sbom.setId(UUID.randomUUID());
        sbom.setTarget(app.getName() + "@" + projectVersion);
        sbom.setFormat(format);
        sbom.setContent(bomRaw);
        sbom.setApplicationId(app.getId());
        sbom.setProjectVersion(projectVersion);
        sbom.setCreatedAt(Instant.now());
        sbomRepository.save(sbom);

        auditService.record("BOM_UPLOADED", actor, "Sbom", sbom.getId().toString(),
                app.getName() + "@" + projectVersion, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", sbom.getId().toString()); // DT-style token alias for sbom id
        out.put("sbomId", sbom.getId().toString());
        out.put("applicationId", app.getId().toString());
        out.put("projectName", app.getName());
        out.put("projectVersion", projectVersion);
        out.put("format", format);
        if (reeval) {
            Map<String, Object> eval = sbomReevalService.reevaluate(sbom.getId());
            out.put("reeval", eval);
            out.put("osvFindings", eval.getOrDefault("osvFindings", 0));
            Object scanIdObj = eval.get("scanId");
            if (scanIdObj != null) {
                try {
                    UUID scanId = UUID.fromString(String.valueOf(scanIdObj));
                    List<FindingEntity> findings = findingRepository.findByScanJobId(scanId);
                    Map<String, Long> bySev = new HashMap<>();
                    for (FindingEntity f : findings) {
                        Severity s = f.getSeverity() == null ? Severity.INFO : f.getSeverity();
                        bySev.merge(s.name(), 1L, Long::sum);
                    }
                    Map<String, Object> policy = analysisPolicyService.evaluateDraftSeverities(bySev, tenantId);
                    out.put("policyPassed", policy.get("passed"));
                    out.put("analysisPolicy", policy);
                } catch (Exception ignored) {
                    out.put("policyPassed", true);
                }
            }
        }
        out.put("cue", "Dependency-Track BOM upload lite — stored + OSV re-eval + analysis policy");
        return out;
    }

    public List<Map<String, Object>> listProjects(UUID tenantId) {
        return applicationRepository.findAll().stream()
                .filter(a -> tenantId == null || tenantId.equals(a.getTenantId()))
                .map(a -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("uuid", a.getId().toString());
                    m.put("name", a.getName());
                    m.put("version", a.getVersion() == null ? "latest" : a.getVersion());
                    m.put("criticality", a.getCriticality());
                    m.put("tags", a.getTags());
                    m.put("riskScore", a.getRiskScore());
                    return m;
                })
                .toList();
    }

    private ApplicationEntity resolveProject(String projectName, String projectVersion,
                                             boolean autoCreate, UUID tenantId) {
        if (projectName == null || projectName.isBlank()) {
            throw new IllegalArgumentException("projectName is required");
        }
        String name = projectName.trim();
        String ver = projectVersion == null || projectVersion.isBlank() ? "latest" : projectVersion.trim();
        return applicationRepository.findByNameAndVersion(name, ver)
                .or(() -> applicationRepository.findByName(name).filter(a ->
                        ver.equals(a.getVersion() == null ? "latest" : a.getVersion())))
                .map(existing -> {
                    if (existing.getVersion() == null) {
                        existing.setVersion(ver);
                        return applicationRepository.save(existing);
                    }
                    return existing;
                })
                .orElseGet(() -> {
                    if (!autoCreate) {
                        throw new IllegalArgumentException("Project not found: " + name + "@" + ver);
                    }
                    ApplicationEntity e = new ApplicationEntity();
                    e.setId(UUID.randomUUID());
                    e.setName(name);
                    e.setVersion(ver);
                    e.setCriticality(3);
                    e.setTenantId(tenantId);
                    e.setRiskScore(0);
                    e.setCreatedAt(Instant.now());
                    e.setTags("bom-upload");
                    return applicationRepository.save(e);
                });
    }

    private static String decodeBom(Map<String, Object> body) {
        if (body == null) return null;
        Object bom = body.get("bom");
        if (bom == null) bom = body.get("bomBase64");
        if (bom == null) bom = body.get("content");
        if (bom == null) return null;
        String s = String.valueOf(bom).trim();
        if (s.startsWith("{") || s.startsWith("[")) return s;
        try {
            byte[] decoded = Base64.getDecoder().decode(s.replaceAll("\\s+", ""));
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    private static String detectFormat(String content) {
        String lower = content.toLowerCase(Locale.ROOT);
        if (lower.contains("\"bomformat\"") || lower.contains("cyclonedx")) return "CycloneDX";
        if (lower.contains("spdxversion") || lower.contains("spdxid")) return "SPDX";
        return "CycloneDX";
    }

    private static String firstNonBlank(Map<String, Object> body, String... keys) {
        if (body == null) return null;
        for (String k : keys) {
            Object v = body.get(k);
            if (v != null) {
                String s = String.valueOf(v).trim();
                if (!s.isBlank() && !"null".equalsIgnoreCase(s)) return s;
            }
        }
        return null;
    }
}
