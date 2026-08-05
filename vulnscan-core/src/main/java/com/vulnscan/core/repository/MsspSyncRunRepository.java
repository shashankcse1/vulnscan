package com.vulnscan.core.repository;

import com.vulnscan.core.entity.MsspSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface MsspSyncRunRepository extends JpaRepository<MsspSyncRunEntity, UUID> {
    List<MsspSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
