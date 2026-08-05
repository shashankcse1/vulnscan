package com.vulnscan.core.repository;

import com.vulnscan.core.entity.WazuhSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface WazuhSyncRunRepository extends JpaRepository<WazuhSyncRunEntity, UUID> {
    List<WazuhSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<WazuhSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
