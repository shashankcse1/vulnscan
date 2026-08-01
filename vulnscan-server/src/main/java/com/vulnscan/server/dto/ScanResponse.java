package com.vulnscan.server.dto;

import com.vulnscan.core.domain.ScanStatus;
import com.vulnscan.core.domain.ScanTargetType;
import com.vulnscan.core.entity.ScanJobEntity;

import java.time.Instant;
import java.util.UUID;

public record ScanResponse(
        UUID id,
        ScanTargetType targetType,
        String target,
        ScanStatus status,
        String enginesUsed,
        String errorMessage,
        Instant createdAt,
        Instant startedAt,
        Instant finishedAt,
        int findingCount,
        UUID tenantId
) {
    public static ScanResponse from(ScanJobEntity job) {
        return new ScanResponse(
                job.getId(),
                job.getTargetType(),
                job.getTarget(),
                job.getStatus(),
                job.getEnginesUsed(),
                job.getErrorMessage(),
                job.getCreatedAt(),
                job.getStartedAt(),
                job.getFinishedAt(),
                job.getFindings() == null ? 0 : job.getFindings().size(),
                job.getTenantId()
        );
    }
}
