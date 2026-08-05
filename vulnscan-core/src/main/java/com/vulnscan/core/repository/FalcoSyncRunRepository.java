package com.vulnscan.core.repository;

import com.vulnscan.core.entity.FalcoSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface FalcoSyncRunRepository extends JpaRepository<FalcoSyncRunEntity, UUID> {
    List<FalcoSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<FalcoSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
