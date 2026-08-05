package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraRiskClassSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraRiskClassSyncRunRepository extends JpaRepository<CraRiskClassSyncRunEntity, UUID> {
    List<CraRiskClassSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CraRiskClassSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
