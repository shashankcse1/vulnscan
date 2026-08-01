package com.vulnscan.core.repository;

import com.vulnscan.core.domain.FindingCategory;
import com.vulnscan.core.domain.Severity;
import com.vulnscan.core.entity.FindingEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FindingRepository extends JpaRepository<FindingEntity, UUID> {
    List<FindingEntity> findByScanJobId(UUID scanJobId);

    List<FindingEntity> findByScanJobIdAndSeverity(UUID scanJobId, Severity severity);

    List<FindingEntity> findByScanJobIdAndCategory(UUID scanJobId, FindingCategory category);

    long countBySeverity(Severity severity);

    long countByCategory(FindingCategory category);

    long countByTenantIdAndSeverity(UUID tenantId, Severity severity);

    long countByTenantIdAndCategory(UUID tenantId, FindingCategory category);

    List<FindingEntity> findTop200ByOrderByRiskScoreDesc();

    List<FindingEntity> findTop200ByTenantIdOrderByRiskScoreDesc(UUID tenantId);
}
