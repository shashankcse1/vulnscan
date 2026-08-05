package com.vulnscan.core.repository;

import com.vulnscan.core.entity.HadolintSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface HadolintSyncRunRepository extends JpaRepository<HadolintSyncRunEntity, UUID> {
    List<HadolintSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<HadolintSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
