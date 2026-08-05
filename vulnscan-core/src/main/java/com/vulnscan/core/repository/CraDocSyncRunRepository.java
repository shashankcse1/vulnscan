package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraDocSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraDocSyncRunRepository extends JpaRepository<CraDocSyncRunEntity, UUID> {
    List<CraDocSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CraDocSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
