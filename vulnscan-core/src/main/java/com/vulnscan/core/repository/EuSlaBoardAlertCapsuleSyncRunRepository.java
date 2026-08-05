package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuSlaBoardAlertCapsuleSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuSlaBoardAlertCapsuleSyncRunRepository extends JpaRepository<EuSlaBoardAlertCapsuleSyncRunEntity, UUID> {
    List<EuSlaBoardAlertCapsuleSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuSlaBoardAlertCapsuleSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
