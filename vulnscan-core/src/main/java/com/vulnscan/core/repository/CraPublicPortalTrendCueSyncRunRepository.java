package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicPortalTrendCueSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicPortalTrendCueSyncRunRepository extends JpaRepository<CraPublicPortalTrendCueSyncRunEntity, UUID> {
    List<CraPublicPortalTrendCueSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraPublicPortalTrendCueSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
