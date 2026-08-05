package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicTransparencyIndexSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicTransparencyIndexSyncRunRepository
        extends JpaRepository<CraPublicTransparencyIndexSyncRunEntity, UUID> {
    List<CraPublicTransparencyIndexSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraPublicTransparencyIndexSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
