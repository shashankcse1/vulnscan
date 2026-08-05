package com.vulnscan.core.repository;

import com.vulnscan.core.entity.CraPublicSbomSyncRunEntity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface CraPublicSbomSyncRunRepository extends JpaRepository<CraPublicSbomSyncRunEntity, UUID> {
    List<CraPublicSbomSyncRunEntity> findByTenantIdOrderByCreatedAtDesc(UUID tenantId);
    List<CraPublicSbomSyncRunEntity> findAllByOrderByCreatedAtDesc();
}
