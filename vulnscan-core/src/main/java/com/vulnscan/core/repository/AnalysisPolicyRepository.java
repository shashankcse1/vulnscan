package com.vulnscan.core.repository;

import com.vulnscan.core.entity.AnalysisPolicyEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface AnalysisPolicyRepository extends JpaRepository<AnalysisPolicyEntity, UUID> {
    Optional<AnalysisPolicyEntity> findFirstByTenantIdAndName(UUID tenantId, String name);
    Optional<AnalysisPolicyEntity> findFirstByTenantIdIsNullAndName(String name);
}
