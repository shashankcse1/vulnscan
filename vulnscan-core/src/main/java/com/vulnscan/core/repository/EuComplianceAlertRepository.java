package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuComplianceAlertEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuComplianceAlertRepository extends JpaRepository<EuComplianceAlertEntity, UUID> {
    List<EuComplianceAlertEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuComplianceAlertEntity> findAllByOrderByCreatedAtDesc();
    List<EuComplianceAlertEntity> findByTenantIdAndStatusOrderByCreatedAtDesc(UUID tenantId, String status);
    long countByTenantIdAndStatus(UUID tenantId, String status);
}
