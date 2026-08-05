package com.vulnscan.core.repository;

import com.vulnscan.core.entity.DoraRoiSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface DoraRoiSyncRunRepository extends JpaRepository<DoraRoiSyncRunEntity, UUID> {
    List<DoraRoiSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<DoraRoiSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
