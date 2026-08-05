package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraSupportWatchSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraSupportWatchSyncRunRepository extends JpaRepository<CraSupportWatchSyncRunEntity, UUID> {
    List<CraSupportWatchSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<CraSupportWatchSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
