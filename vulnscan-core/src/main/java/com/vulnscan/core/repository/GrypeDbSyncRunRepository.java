package com.vulnscan.core.repository;

import com.vulnscan.core.entity.GrypeDbSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface GrypeDbSyncRunRepository extends JpaRepository<GrypeDbSyncRunEntity, UUID> {
    List<GrypeDbSyncRunEntity> findAllByOrderByCreatedAtDesc();
    List<GrypeDbSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
}
