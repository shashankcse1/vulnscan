package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuComplianceDetectRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuComplianceDetectRunRepository extends JpaRepository<EuComplianceDetectRunEntity, UUID> {
    List<EuComplianceDetectRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuComplianceDetectRunEntity> findAllByOrderByCreatedAtDesc();
}
