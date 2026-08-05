package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicDocSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicDocSyncRunRepository extends JpaRepository<CraPublicDocSyncRunEntity, UUID> {
    List<CraPublicDocSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraPublicDocSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
