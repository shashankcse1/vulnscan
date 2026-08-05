package com.vulnscan.core.repository;

import com.vulnscan.core.entity.ProwlerSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ProwlerSyncRunRepository extends JpaRepository<ProwlerSyncRunEntity, UUID> {
    List<ProwlerSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<ProwlerSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
