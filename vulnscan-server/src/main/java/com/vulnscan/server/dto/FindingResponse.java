package com.vulnscan.server.dto;

import com.vulnscan.core.domain.Exposure;
import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.FindingStatus;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;

import java.time.Instant;
import java.util.UUID;

public record FindingResponse(
        UUID id,
        UUID scanJobId,
        UUID tenantId,
        String title,
        String description,
        Severity severity,
        int riskScore,
        FindingCategory category,
        String subCategory,
        String language,
        String ecosystem,
        String cveId,
        String cweId,
        Double epss,
        boolean kev,
        Exposure exposure,
        String packageName,
        String packageVersion,
        String location,
        String remediation,
        FindingStatus status,
        String fingerprint,
        boolean redacted,
        String engineUsed,
        String complianceTags,
        Instant firstSeen,
        Instant slaDueAt,
        boolean slaBreached,
        String playbookId,
        String assignee,
        String ownerHint
) {
    public static FindingResponse from(FindingEntity f) {
        return new FindingResponse(
                f.getId(),
                f.getScanJob() != null ? f.getScanJob().getId() : null,
                f.getTenantId(),
                f.getTitle(),
                f.getDescription(),
                f.getSeverity(),
                f.getRiskScore(),
                f.getCategory(),
                f.getSubCategory(),
                f.getLanguage(),
                f.getEcosystem(),
                f.getCveId(),
                f.getCweId(),
                f.getEpss(),
                f.isKev(),
                f.getExposure(),
                f.getPackageName(),
                f.getPackageVersion(),
                f.getLocation(),
                f.getRemediation(),
                f.getStatus(),
                f.getFingerprint(),
                f.isRedacted(),
                f.getEngineUsed(),
                f.getComplianceTags(),
                f.getFirstSeen(),
                f.getSlaDueAt(),
                f.isSlaBreached(),
                f.getPlaybookId(),
                f.getAssignee(),
                f.getOwnerHint()
        );
    }
}
