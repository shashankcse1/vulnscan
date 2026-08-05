package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ChainguardSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ChainguardSyncRunRepository extends JpaRepository<ChainguardSyncRunEntity, UUID> {
    List<ChainguardSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<ChainguardSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
