package com.vulnscan.core.repository;

import com.vulnscan.core.entity.EuTrendAlertSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface EuTrendAlertSyncRunRepository extends JpaRepository<EuTrendAlertSyncRunEntity, UUID> {
    List<EuTrendAlertSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<EuTrendAlertSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
