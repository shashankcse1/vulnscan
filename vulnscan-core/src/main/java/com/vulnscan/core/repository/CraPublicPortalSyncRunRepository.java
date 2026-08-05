package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicPortalSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicPortalSyncRunRepository extends JpaRepository<CraPublicPortalSyncRunEntity, UUID> {
    List<CraPublicPortalSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CraPublicPortalSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
