package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuComplianceSnapshotEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuComplianceSnapshotRepository extends JpaRepository<EuComplianceSnapshotEntity, UUID> {
    List<EuComplianceSnapshotEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuComplianceSnapshotEntity> findAllByOrderByCreatedAtDesc();
}
