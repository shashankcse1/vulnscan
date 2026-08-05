package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuComplianceSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuComplianceSyncRunRepository extends JpaRepository<EuComplianceSyncRunEntity, UUID> {
    List<EuComplianceSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuComplianceSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
