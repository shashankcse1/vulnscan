package com.vulnscan.core.repository;

import com.vulnscan.core.entity.TerrascanSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface TerrascanSyncRunRepository extends JpaRepository<TerrascanSyncRunEntity, UUID> {
    List<TerrascanSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<TerrascanSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
