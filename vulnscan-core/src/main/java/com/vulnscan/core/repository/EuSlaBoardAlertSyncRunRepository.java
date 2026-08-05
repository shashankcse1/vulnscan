package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuSlaBoardAlertSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuSlaBoardAlertSyncRunRepository extends JpaRepository<EuSlaBoardAlertSyncRunEntity, UUID> {
    List<EuSlaBoardAlertSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuSlaBoardAlertSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
