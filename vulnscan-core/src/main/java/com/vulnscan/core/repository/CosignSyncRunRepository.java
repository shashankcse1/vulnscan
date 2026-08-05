package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CosignSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CosignSyncRunRepository extends JpaRepository<CosignSyncRunEntity, UUID> {
    List<CosignSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CosignSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
