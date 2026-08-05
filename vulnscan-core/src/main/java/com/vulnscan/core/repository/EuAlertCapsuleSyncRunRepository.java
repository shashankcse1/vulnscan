package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuAlertCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuAlertCapsuleSyncRunRepository extends JpaRepository<EuAlertCapsuleSyncRunEntity, UUID> {
    List<EuAlertCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuAlertCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
