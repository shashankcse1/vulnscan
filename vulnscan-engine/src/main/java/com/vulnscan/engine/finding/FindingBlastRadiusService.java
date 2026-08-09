package com.vulnscan.engine.finding;

import com.vulnscan.core.entity.FindingEntity;
import com.vulnscan.core.repository.FindingRepository;
import com.vulnscan.engine.audit.AuditService;
import com.vulnscan.engine.portfolio.PortfolioAnalysisService;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Wave 355 — Finding/CVE → affected projects blast radius (ASPM deepen).
 * Reuses portfolio cveImpact; package fallback — not Wiz attack-path SaaS.
 */
@Service
public class FindingBlastRadiusService {

    public static final String CUE =
            "Finding blast-radius lite — CVE/package → affected projects; not Wiz attack-path / not Neo4j required";

    private final FindingRepository findingRepository;
    private final PortfolioAnalysisService portfolioAnalysisService;
    private final AuditService auditService;

    public FindingBlastRadiusService(FindingRepository findingRepository,
                                     PortfolioAnalysisService portfolioAnalysisService,
                                     AuditService auditService) {
        this.findingRepository = findingRepository;
        this.portfolioAnalysisService = portfolioAnalysisService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> blast(Map<String, Object> body, UUID tenantId, String actor) {
        UUID findingId = parseUuid(body == null ? null : body.get("findingId"));
        String cveId = body == null || body.get("cveId") == null ? null
                : String.valueOf(body.get("cveId")).trim();

        FindingEntity f = null;
        if (findingId != null) {
            f = findingRepository.findById(findingId)
                    .orElseThrow(() -> new IllegalArgumentException("Finding not found"));
            if (cveId == null || cveId.isBlank()) {
                cveId = f.getCveId();
            }
        }
        if ((cveId == null || cveId.isBlank()) && f == null) {
            throw new IllegalArgumentException("findingId or cveId is required");
        }

        Map<String, Object> impact;
        String mode;
        if (cveId != null && !cveId.isBlank()) {
            impact = portfolioAnalysisService.cveImpact(cveId, tenantId);
            mode = "CVE";
        } else {
            String pkg = f.getPackageName();
            String ver = f.getPackageVersion() == null ? "" : f.getPackageVersion();
            String key = pkg + (ver.isBlank() ? "" : "@" + ver);
            impact = portfolioAnalysisService.componentVulnerabilities(key, tenantId, 50);
            mode = "COMPONENT";
        }

        auditService.record("FINDING_BLAST_RADIUS", actor, "FindingBlast",
                findingId == null ? cveId : findingId.toString(),
                "mode=" + mode, tenantId);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("mode", mode);
        out.put("findingId", findingId == null ? null : findingId.toString());
        out.put("cveId", cveId);
        if (f != null) {
            out.put("packageName", f.getPackageName());
            out.put("packageVersion", f.getPackageVersion());
            out.put("fingerprint", f.getFingerprint());
        }
        out.put("impact", impact);
        out.put("affectedProjects", impact.get("affectedProjects") != null
                ? impact.get("affectedProjects")
                : (impact.get("projects") instanceof List<?> l ? l.size() : 0));
        out.put("wave", 355);
        out.put("cue", CUE);
        return out;
    }

    private static UUID parseUuid(Object o) {
        if (o == null) return null;
        try {
            return UUID.fromString(String.valueOf(o).trim());
        } catch (Exception e) {
            return null;
        }
    }
}
