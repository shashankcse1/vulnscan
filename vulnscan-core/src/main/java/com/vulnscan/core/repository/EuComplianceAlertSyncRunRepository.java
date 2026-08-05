package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuComplianceAlertSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuComplianceAlertSyncRunRepository extends JpaRepository<EuComplianceAlertSyncRunEntity, UUID> {
    List<EuComplianceAlertSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<EuComplianceAlertSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
